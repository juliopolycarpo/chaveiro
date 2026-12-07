// SPDX-License-Identifier: GPL-3.0-or-later

//! One conversation with the daemon: what each thing the user does, and each verdict the
//! daemon sends, leads to.
//!
//! The window forwards events here and acts on the [`Step`] it gets back. Nothing in this
//! module knows about the toolkit, so every path a request can take is tested without a
//! window.

use std::io::{self, Write};
use std::time::Duration;

use chaveiro_prompt_proto::{
    Ask, Decision, PromptRequest, PromptResponse, Secret, Verdict, write_message,
};

/// How long a yes/no dialog ignores approval after it appears.
///
/// The dialog opens over whatever the user was doing. A key already on its way down, or a
/// click aimed at the window underneath, must not approve a request nobody has read yet.
pub const ARMING_DELAY: Duration = Duration::from_millis(400);

/// What the window does next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Nothing: the event did not count.
    Stay,
    /// The answer is with the daemon; show that it is being checked.
    AwaitVerdict,
    /// The daemon refused the secret; show `message` and let the user try again.
    AskAgain {
        /// The daemon's words, such as "Wrong passphrase."
        message: String,
    },
    /// Done: close the window and exit.
    Finish,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Asking,
    AwaitingVerdict,
    Finished,
}

/// The state of one request, and the pipe its answers go to.
#[derive(Debug)]
pub struct Session<W> {
    id: String,
    ask: Ask,
    retention_values: Vec<String>,
    /// False when the daemon is not there to send a verdict, as when the request came from
    /// a file. The first answer then ends the session.
    verdict_expected: bool,
    answers: W,
    phase: Phase,
}

impl<W: Write> Session<W> {
    /// Starts the session for `request`, writing answers to `answers`.
    pub fn new(request: &PromptRequest, answers: W, verdict_expected: bool) -> Self {
        Self {
            id: request.id.clone(),
            ask: request.ask,
            retention_values: request
                .retention
                .as_ref()
                .map(|offered| offered.choices.clone())
                .unwrap_or_default(),
            verdict_expected,
            answers,
            phase: Phase::Asking,
        }
    }

    /// The user approved, `shown_for` after the window appeared.
    ///
    /// `secret` is what the password field held and `retention_index` the selected
    /// retention. An approval that comes too soon, without a secret the request asked for,
    /// or while an earlier answer is being checked does not count.
    pub fn approve(
        &mut self,
        secret: String,
        retention_index: usize,
        burst: bool,
        shown_for: Duration,
    ) -> io::Result<Step> {
        let secret = Secret::new(secret);
        if self.phase != Phase::Asking {
            return Ok(Step::Stay);
        }
        let secret = if self.ask.needs_secret() {
            if secret.expose().is_empty() {
                return Ok(Step::Stay);
            }
            Some(secret)
        } else {
            if shown_for < ARMING_DELAY {
                return Ok(Step::Stay);
            }
            None
        };
        let response = PromptResponse {
            id: self.id.clone(),
            decision: Decision::Approve,
            secret,
            retention: self.retention_values.get(retention_index).cloned(),
            burst,
        };
        write_message(&mut self.answers, &response)?;
        // A yes has nothing the daemon could refuse, so nothing is left to wait for.
        if self.verdict_expected && self.ask.needs_secret() {
            self.phase = Phase::AwaitingVerdict;
            Ok(Step::AwaitVerdict)
        } else {
            self.phase = Phase::Finished;
            Ok(Step::Finish)
        }
    }

    /// The user denied, by the button, the Escape key or closing the window.
    pub fn deny(&mut self) -> io::Result<Step> {
        if self.phase == Phase::Asking {
            let response = PromptResponse {
                id: self.id.clone(),
                decision: Decision::Deny,
                secret: None,
                retention: None,
                burst: false,
            };
            write_message(&mut self.answers, &response)?;
        }
        // While an answer is being checked, a second one would be out of turn; the window
        // closes and the daemon sees the pipe end.
        self.phase = Phase::Finished;
        Ok(Step::Finish)
    }

    /// The daemon replied to an answer.
    pub fn verdict(&mut self, verdict: Verdict) -> Step {
        match verdict {
            Verdict::Rejected { message } if self.phase == Phase::AwaitingVerdict => {
                self.phase = Phase::Asking;
                Step::AskAgain { message }
            }
            // A refusal of an answer that was never sent has nothing to retry.
            Verdict::Rejected { .. } if self.phase == Phase::Asking => Step::Stay,
            Verdict::Accepted | Verdict::Cancelled | Verdict::Rejected { .. } => self.finish(),
        }
    }

    /// The daemon closed its end, or the time ran out: nobody is left to answer.
    pub fn finish(&mut self) -> Step {
        self.phase = Phase::Finished;
        Step::Finish
    }
}

#[cfg(test)]
mod tests {
    use chaveiro_prompt_proto::{
        Action, KeySource, Origin, PROTOCOL_VERSION, RetentionChoices, Subject, read_message,
    };

    use super::*;

    const READ: Duration = Duration::from_secs(2);

    fn request(ask: Ask) -> PromptRequest {
        PromptRequest {
            version: PROTOCOL_VERSION,
            id: "request-9".into(),
            ask,
            subject: Subject::SshKey {
                name: "work".into(),
                fingerprint: "SHA256:abc".into(),
                algorithm: "ED25519".into(),
                source: KeySource::File,
            },
            action: Action::SshSignature { namespace: "git".into() },
            origin: Origin::Local,
            process: None,
            retention: Some(RetentionChoices {
                choices: vec!["never".into(), "15m".into(), "8h".into()],
                default: "8h".into(),
            }),
            burst_seconds: Some(30),
            code_source: None,
            timeout_ms: 60_000,
        }
    }

    /// The answers a session wrote, decoded the way the daemon reads them.
    fn written(session: &Session<Vec<u8>>) -> Vec<PromptResponse> {
        let mut source = session.answers.as_slice();
        let mut responses = Vec::new();
        while let Ok(Some(response)) = read_message::<PromptResponse>(&mut source) {
            responses.push(response);
        }
        responses
    }

    #[test]
    fn approving_a_yes_or_no_request_answers_and_finishes() {
        let mut session = Session::new(&request(Ask::Confirm), Vec::new(), true);

        let step = session.approve(String::new(), 1, false, READ);

        assert_eq!(step.ok(), Some(Step::Finish));
        assert_eq!(
            written(&session),
            [PromptResponse {
                id: "request-9".into(),
                decision: Decision::Approve,
                secret: None,
                retention: Some("15m".into()),
                burst: false,
            }]
        );
    }

    #[test]
    fn approval_before_the_dialog_could_be_read_does_not_count() {
        let mut session = Session::new(&request(Ask::Confirm), Vec::new(), true);

        let early =
            session.approve(String::new(), 0, false, ARMING_DELAY - Duration::from_millis(1));
        assert_eq!(early.ok(), Some(Step::Stay));
        assert_eq!(written(&session), []);

        let burst = session.approve(String::new(), 0, true, Duration::ZERO);
        assert_eq!(burst.ok(), Some(Step::Stay));
        assert_eq!(written(&session), []);

        let on_time = session.approve(String::new(), 0, false, ARMING_DELAY);
        assert_eq!(on_time.ok(), Some(Step::Finish));
        assert_eq!(written(&session).len(), 1);
    }

    #[test]
    fn burst_approval_is_marked_in_the_answer() {
        let mut session = Session::new(&request(Ask::Confirm), Vec::new(), true);

        let step = session.approve(String::new(), 2, true, READ);

        assert_eq!(step.ok(), Some(Step::Finish));
        assert_eq!(written(&session).first().map(|response| response.burst), Some(true));
    }

    #[test]
    fn typed_secret_is_sent_at_once_and_waits_for_the_verdict() {
        let mut session = Session::new(&request(Ask::Passphrase), Vec::new(), true);

        // Typing is slower than any stray key, so a secret needs no arming delay.
        let step = session.approve("hunter2".into(), 2, false, Duration::ZERO);

        assert_eq!(step.ok(), Some(Step::AwaitVerdict));
        let responses = written(&session);
        let secret = responses.first().and_then(|r| r.secret.as_ref()).map(Secret::expose);
        assert_eq!(secret, Some("hunter2"));
        assert_eq!(responses.first().and_then(|r| r.retention.as_deref()), Some("8h"));
    }

    #[test]
    fn empty_secret_is_not_an_answer() {
        let mut session = Session::new(&request(Ask::MasterPassword), Vec::new(), true);

        let step = session.approve(String::new(), 0, false, READ);

        assert_eq!(step.ok(), Some(Step::Stay));
        assert_eq!(written(&session), []);
    }

    #[test]
    fn refused_secret_is_asked_again_and_the_second_answer_is_sent() {
        let mut session = Session::new(&request(Ask::Passphrase), Vec::new(), true);
        assert_eq!(session.approve("wrong".into(), 0, false, READ).ok(), Some(Step::AwaitVerdict));

        let refused = session.verdict(Verdict::Rejected { message: "Wrong passphrase.".into() });
        assert_eq!(refused, Step::AskAgain { message: "Wrong passphrase.".into() });

        assert_eq!(session.approve("right".into(), 0, false, READ).ok(), Some(Step::AwaitVerdict));
        assert_eq!(session.verdict(Verdict::Accepted), Step::Finish);
        let secrets: Vec<Option<String>> = written(&session)
            .iter()
            .map(|response| response.secret.as_ref().map(|secret| secret.expose().to_owned()))
            .collect();
        assert_eq!(secrets, [Some("wrong".to_owned()), Some("right".to_owned())]);
    }

    #[test]
    fn second_approval_while_the_first_is_checked_does_not_count() {
        let mut session = Session::new(&request(Ask::Passphrase), Vec::new(), true);
        assert_eq!(session.approve("one".into(), 0, false, READ).ok(), Some(Step::AwaitVerdict));

        let again = session.approve("two".into(), 0, false, READ);

        assert_eq!(again.ok(), Some(Step::Stay));
        assert_eq!(written(&session).len(), 1);
    }

    #[test]
    fn secret_from_a_request_file_finishes_without_a_verdict() {
        let mut session = Session::new(&request(Ask::Passphrase), Vec::new(), false);

        let step = session.approve("hunter2".into(), 0, false, READ);

        assert_eq!(step.ok(), Some(Step::Finish));
    }

    #[test]
    fn denial_is_answered_and_finishes() {
        let mut session = Session::new(&request(Ask::Passphrase), Vec::new(), true);

        let step = session.deny();

        assert_eq!(step.ok(), Some(Step::Finish));
        assert_eq!(
            written(&session),
            [PromptResponse {
                id: "request-9".into(),
                decision: Decision::Deny,
                secret: None,
                retention: None,
                burst: false,
            }]
        );
    }

    #[test]
    fn closing_while_an_answer_is_checked_sends_no_second_answer() {
        let mut session = Session::new(&request(Ask::Passphrase), Vec::new(), true);
        assert_eq!(session.approve("one".into(), 0, false, READ).ok(), Some(Step::AwaitVerdict));

        let step = session.deny();

        assert_eq!(step.ok(), Some(Step::Finish));
        assert_eq!(written(&session).len(), 1);
    }

    #[test]
    fn cancellation_and_acceptance_finish_from_any_state() {
        for verdict in [Verdict::Cancelled, Verdict::Accepted] {
            let mut session = Session::new(&request(Ask::Passphrase), Vec::new(), true);
            assert_eq!(session.verdict(verdict), Step::Finish);
            // Nothing is answered once the session is over.
            assert_eq!(session.approve("late".into(), 0, false, READ).ok(), Some(Step::Stay));
            assert_eq!(written(&session), []);
        }
    }

    #[test]
    fn refusal_of_an_answer_that_was_never_sent_changes_nothing() {
        let mut session = Session::new(&request(Ask::Passphrase), Vec::new(), true);

        let step = session.verdict(Verdict::Rejected { message: "Wrong passphrase.".into() });

        assert_eq!(step, Step::Stay);
        assert_eq!(session.approve("first".into(), 0, false, READ).ok(), Some(Step::AwaitVerdict));
    }

    /// A pipe whose reader went away.
    struct ClosedPipe;

    impl Write for ClosedPipe {
        fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn answer_that_cannot_be_written_is_an_error_not_an_approval() {
        let mut session = Session::new(&request(Ask::Confirm), ClosedPipe, true);

        let step = session.approve(String::new(), 0, false, READ);

        assert_eq!(step.map_err(|error| error.kind()), Err(io::ErrorKind::BrokenPipe));
    }
}

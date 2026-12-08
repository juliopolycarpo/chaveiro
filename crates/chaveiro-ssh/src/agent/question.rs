// SPDX-License-Identifier: GPL-3.0-or-later

//! Questions that are not about one signature: unlocking a vault, logging in.
//!
//! They go through the agent because the agent owns the user's attention: one dialog at a
//! time, whoever asks. The caller describes the question and judges each answer; the
//! agent queues it, times it and counts the wrong answers.

use std::sync::PoisonError;
use std::sync::atomic::Ordering;

use chaveiro_prompt_proto as proto;

use super::{Agent, Approver, AskOutcome, MAX_SECRET_ATTEMPTS};

/// What to ask the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// What the answer has to carry.
    pub ask: proto::Ask,
    /// The secret the question is about.
    pub subject: proto::Subject,
    /// What it will be used for.
    pub action: proto::Action,
    /// Where the request came from.
    pub origin: proto::Origin,
    /// The process that asked, when the transport could tell.
    pub process: Option<proto::Process>,
    /// Where the user finds the code, for [`proto::Ask::Code`].
    pub code_source: Option<proto::CodeSource>,
}

/// What the caller makes of one approving answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Judgement {
    /// The answer did what was asked. The dialog closes.
    Accept,
    /// The secret was wrong. The user reads the text and may try again.
    Wrong(String),
    /// Nothing the user types can help: the dialog closes with this reason.
    Stop(String),
}

/// How a question ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuestionOutcome {
    /// An answer was accepted.
    Accepted,
    /// The user said no.
    Denied,
    /// The secret was wrong too many times.
    TooManyAttempts,
    /// Nobody answered in time.
    TimedOut,
    /// Whoever asked went away.
    Cancelled,
    /// Nobody can be asked: there is no prompter, or no session to show it in.
    NoPrompter,
    /// The caller stopped the dialog, with its reason.
    Stopped(String),
    /// The prompter could not run or broke the contract.
    Failed(String),
}

impl QuestionOutcome {
    /// The outcome as the audit log names it. `None` for an accepted answer.
    #[must_use]
    pub const fn audit_reason(&self) -> Option<&'static str> {
        match self {
            Self::Accepted => None,
            Self::Denied => Some("user-denied"),
            Self::TooManyAttempts => Some("too-many-attempts"),
            Self::TimedOut => Some("timeout"),
            Self::Cancelled => Some("cancelled"),
            Self::NoPrompter => Some("no-prompter"),
            Self::Stopped(_) => Some("unavailable"),
            Self::Failed(_) => Some("prompter-failed"),
        }
    }
}

const fn answer_required_message(ask: proto::Ask) -> &'static str {
    match ask {
        proto::Ask::MasterPassword => "Type the master password.",
        proto::Ask::Passphrase => "Type the passphrase.",
        proto::Ask::Code => "Type the code.",
        proto::Ask::Confirm => "",
    }
}

impl Agent {
    /// Asks the user `question`, after any dialog that is already open. `judge` sees each
    /// approving answer; `cancelled` is polled while waiting, in line and in the dialog.
    ///
    /// `terminal` is the terminal of the client that asked, when it offered one. It is
    /// asked only for a typed secret, and only when no dialog can open.
    pub fn ask_question(
        &self,
        question: Question,
        terminal: Option<&dyn Approver>,
        cancelled: &dyn Fn() -> bool,
        judge: &mut dyn FnMut(&proto::PromptResponse) -> Judgement,
    ) -> QuestionOutcome {
        let _turn = self.prompt_turn.lock().unwrap_or_else(PoisonError::into_inner);
        // The asker may have given up while it waited in line.
        if cancelled() {
            return QuestionOutcome::Cancelled;
        }
        let Some((approver, _)) = self.approver_for(question.ask.needs_secret(), terminal) else {
            return QuestionOutcome::NoPrompter;
        };

        let id = self.next_request_id.fetch_add(1, Ordering::Relaxed).to_string();
        let ask = question.ask;
        let request = proto::PromptRequest {
            version: proto::PROTOCOL_VERSION,
            id: id.clone(),
            ask,
            subject: question.subject,
            action: question.action,
            origin: question.origin,
            process: question.process,
            retention: None,
            burst_seconds: None,
            code_source: question.code_source,
            timeout_ms: u64::try_from(self.settings().prompt_timeout.as_millis())
                .unwrap_or(u64::MAX),
        };

        let mut ended: Option<QuestionOutcome> = None;
        let mut wrong_attempts = 0;
        let outcome = approver.ask(&request, cancelled, &mut |response| {
            if response.id != id {
                ended = Some(QuestionOutcome::Failed(format!(
                    "(prompt response): expected id {id} | received: {}",
                    response.id
                )));
                return proto::Verdict::Cancelled;
            }
            if response.decision == proto::Decision::Deny {
                ended = Some(QuestionOutcome::Denied);
                return proto::Verdict::Accepted;
            }
            let has_answer =
                response.secret.as_ref().is_some_and(|secret| !secret.expose().is_empty());
            if ask.needs_secret() && !has_answer {
                return proto::Verdict::Rejected {
                    message: answer_required_message(ask).to_owned(),
                };
            }
            match judge(&response) {
                Judgement::Accept => {
                    ended = Some(QuestionOutcome::Accepted);
                    proto::Verdict::Accepted
                }
                Judgement::Wrong(message) => {
                    wrong_attempts += 1;
                    if wrong_attempts >= MAX_SECRET_ATTEMPTS {
                        ended = Some(QuestionOutcome::TooManyAttempts);
                        proto::Verdict::Cancelled
                    } else {
                        proto::Verdict::Rejected { message }
                    }
                }
                Judgement::Stop(reason) => {
                    ended = Some(QuestionOutcome::Stopped(reason));
                    proto::Verdict::Cancelled
                }
            }
        });

        match (outcome, ended) {
            (_, Some(ended)) => ended,
            (AskOutcome::Answered, None) => QuestionOutcome::Failed(
                "(prompter): expected an answer before it finished | received: none".to_owned(),
            ),
            (AskOutcome::TimedOut, None) => QuestionOutcome::TimedOut,
            (AskOutcome::Cancelled, None) => QuestionOutcome::Cancelled,
            (AskOutcome::Failed(reason), None) => QuestionOutcome::Failed(reason),
        }
    }
}

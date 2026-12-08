// SPDX-License-Identifier: GPL-3.0-or-later

//! Helpers shared by the tests of this crate.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use chaveiro_core::engine::Prompter;
use chaveiro_prompt_proto as prompt;
use chaveiro_ssh::agent::{Approver, AskOutcome};

/// The passphrase of the encrypted fixture key, `id_ed25519`.
pub(crate) const PASSPHRASE: &str = "correct horse battery staple";

/// One answer of [`ScriptedDialog`].
#[derive(Debug, Clone)]
pub(crate) enum DialogAnswer {
    Approve,
    Secret(&'static str),
    Deny,
    /// Lets the request time out.
    Silence,
}

#[derive(Default)]
struct ScriptedDialogState {
    answers: VecDeque<DialogAnswer>,
    shown: Vec<prompt::PromptRequest>,
    /// Runs once the next dialog is on screen, before it is answered.
    while_open: Option<Box<dyn FnOnce() + Send>>,
}

/// The daemon's dialog, answering from a script and keeping what it was shown.
#[derive(Clone, Default)]
pub(crate) struct ScriptedDialog(Arc<Mutex<ScriptedDialogState>>);

impl ScriptedDialog {
    pub(crate) fn answering(answers: &[DialogAnswer]) -> Self {
        let dialog = Self::default();
        dialog.0.lock().unwrap().answers = answers.iter().cloned().collect();
        dialog
    }

    pub(crate) fn while_open(&self, event: impl FnOnce() + Send + 'static) {
        self.0.lock().unwrap().while_open = Some(Box::new(event));
    }

    pub(crate) fn shown(&self) -> Vec<prompt::PromptRequest> {
        self.0.lock().unwrap().shown.clone()
    }
}

impl Approver for ScriptedDialog {
    fn available(&self) -> Prompter {
        Prompter::Graphical
    }

    fn ask(
        &self,
        request: &prompt::PromptRequest,
        _cancelled: &dyn Fn() -> bool,
        respond: &mut dyn FnMut(prompt::PromptResponse) -> prompt::Verdict,
    ) -> AskOutcome {
        let while_open = {
            let mut state = self.0.lock().unwrap();
            state.shown.push(request.clone());
            state.while_open.take()
        };
        if let Some(event) = while_open {
            event();
        }
        loop {
            let Some(answer) = self.0.lock().unwrap().answers.pop_front() else {
                return AskOutcome::TimedOut;
            };
            let (decision, secret) = match answer {
                DialogAnswer::Approve => (prompt::Decision::Approve, None),
                DialogAnswer::Secret(secret) => {
                    (prompt::Decision::Approve, Some(prompt::Secret::new(secret.to_owned())))
                }
                DialogAnswer::Deny => (prompt::Decision::Deny, None),
                DialogAnswer::Silence => return AskOutcome::TimedOut,
            };
            let verdict = respond(prompt::PromptResponse {
                id: request.id.clone(),
                decision,
                secret,
                retention: None,
                burst: false,
            });
            match verdict {
                prompt::Verdict::Accepted => return AskOutcome::Answered,
                prompt::Verdict::Cancelled => return AskOutcome::Cancelled,
                prompt::Verdict::Rejected { .. } => {}
            }
        }
    }
}

/// A client's terminal that approves anything put to it, typing the fixture passphrase.
pub(crate) struct ApprovingTerminal;

impl Approver for ApprovingTerminal {
    fn available(&self) -> Prompter {
        Prompter::Terminal
    }

    fn ask(
        &self,
        request: &prompt::PromptRequest,
        _cancelled: &dyn Fn() -> bool,
        respond: &mut dyn FnMut(prompt::PromptResponse) -> prompt::Verdict,
    ) -> AskOutcome {
        respond(prompt::PromptResponse {
            id: request.id.clone(),
            decision: prompt::Decision::Approve,
            secret: Some(prompt::Secret::new(PASSPHRASE.to_owned())),
            retention: None,
            burst: false,
        });
        AskOutcome::Answered
    }
}

/// The `scripted_prompter` example, which cargo builds together with the tests.
///
/// Cargo puts examples in an `examples` directory of the profile directory, and test
/// binaries somewhere below that directory, at a depth that changed between cargo
/// versions. So the search walks up from the test binary.
pub(crate) fn scripted_prompter() -> PathBuf {
    let name = if cfg!(windows) { "scripted_prompter.exe" } else { "scripted_prompter" };
    let test_binary = std::env::current_exe().unwrap();
    test_binary
        .ancestors()
        .map(|directory| directory.join("examples").join(name))
        .find(|candidate| candidate.is_file())
        .unwrap_or_else(|| {
            panic!(
                "(scripted prompter): expected examples/{name} in a directory above {} | received: none",
                test_binary.display()
            )
        })
}

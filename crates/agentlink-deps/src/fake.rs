use std::collections::VecDeque;
use std::sync::Mutex;

use crate::error::DepsError;
use crate::host::{Downloader, HttpGet, HttpResponse, UrlOpener};
use crate::install::{ElevationPlan, Elevator};
use crate::runner::{ChildProcess, CommandOutput, CommandRequest, CommandRunner, ProcessSpawner};

#[derive(Clone)]
struct Rule {
    program: String,
    args_prefix: Vec<String>,
    responses: VecDeque<Result<CommandOutput, DepsError>>,
    default: Option<CommandOutput>,
}

#[derive(Default)]
struct ScriptState {
    rules: Vec<Rule>,
    calls: Vec<CommandRequest>,
    unmatched_status: i32,
}

/// Test double that answers scripted commands and records every call.
#[derive(Default)]
pub struct ScriptedRunner {
    inner: Mutex<ScriptState>,
}

impl ScriptedRunner {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn when(&self, program: &str, args: &[&str]) -> RuleBuilder<'_> {
        RuleBuilder {
            runner: self,
            program: program.to_string(),
            args: args.iter().map(|arg| (*arg).to_string()).collect(),
        }
    }

    pub fn calls(&self) -> Vec<CommandRequest> {
        self.lock().calls.clone()
    }

    pub fn call_displays(&self) -> Vec<String> {
        self.calls()
            .into_iter()
            .map(|call| call.display())
            .collect()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ScriptState> {
        self.inner.lock().unwrap_or_else(|err| err.into_inner())
    }
}

pub struct RuleBuilder<'a> {
    runner: &'a ScriptedRunner,
    program: String,
    args: Vec<String>,
}

impl RuleBuilder<'_> {
    pub fn then_ok(self, stdout: &str) -> Self {
        self.then_output(CommandOutput::ok(stdout))
    }

    pub fn then_output(self, output: CommandOutput) -> Self {
        self.push(Ok(output));
        self
    }

    pub fn then_default(self, output: CommandOutput) {
        let mut guard = self.runner.lock();
        if let Some(rule) = guard
            .rules
            .iter_mut()
            .find(|rule| rule.program == self.program && rule.args_prefix == self.args)
        {
            rule.default = Some(output);
        } else {
            guard.rules.push(Rule {
                program: self.program,
                args_prefix: self.args,
                responses: VecDeque::new(),
                default: Some(output),
            });
        }
    }

    fn push(&self, response: Result<CommandOutput, DepsError>) {
        let mut guard = self.runner.lock();
        if let Some(rule) = guard
            .rules
            .iter_mut()
            .find(|rule| rule.program == self.program && rule.args_prefix == self.args)
        {
            rule.responses.push_back(response);
        } else {
            let mut responses = VecDeque::new();
            responses.push_back(response);
            guard.rules.push(Rule {
                program: self.program.clone(),
                args_prefix: self.args.clone(),
                responses,
                default: None,
            });
        }
    }
}

impl CommandRunner for ScriptedRunner {
    fn run(&self, command: &CommandRequest) -> Result<CommandOutput, DepsError> {
        let mut guard = self.lock();
        guard.calls.push(command.clone());
        let program = stem(&command.program);
        let mut chosen = None;
        for (index, rule) in guard.rules.iter().enumerate() {
            if stem(&rule.program) == program
                && command.args.starts_with(&rule.args_prefix)
                && (!rule.responses.is_empty() || rule.default.is_some())
            {
                chosen = Some(index);
                break;
            }
        }
        if let Some(index) = chosen {
            let rule = &mut guard.rules[index];
            if let Some(response) = rule.responses.pop_front() {
                return response;
            }
            if let Some(default) = &rule.default {
                return Ok(default.clone());
            }
        }
        Ok(CommandOutput::fail(
            guard.unmatched_status.max(1),
            "",
            "not found",
        ))
    }
}

fn stem(program: &str) -> String {
    let name = program.rsplit(['\\', '/']).next().unwrap_or(program);
    name.trim_end_matches(".exe")
        .trim_end_matches(".EXE")
        .to_ascii_lowercase()
}

#[derive(Default)]
pub struct RecordingElevator {
    pub calls: Mutex<Vec<ElevationPlan>>,
    pub fail: Mutex<bool>,
}

impl RecordingElevator {
    pub fn count(&self) -> usize {
        self.calls
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .len()
    }

    pub fn scripts(&self) -> Vec<String> {
        self.calls
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .iter()
            .map(|plan| plan.script.clone())
            .collect()
    }
}

impl Elevator for RecordingElevator {
    fn run_elevated(&self, plan: &ElevationPlan) -> Result<CommandOutput, DepsError> {
        self.calls
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(plan.clone());
        if *self.fail.lock().unwrap_or_else(|err| err.into_inner()) {
            return Err(DepsError::message("UAC cancelled"));
        }
        Ok(CommandOutput::ok("elevated"))
    }
}

#[derive(Default)]
pub struct RecordingOpener {
    pub urls: Mutex<Vec<String>>,
}

impl UrlOpener for RecordingOpener {
    fn open(&self, url: &str) -> Result<(), DepsError> {
        self.urls
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(url.to_string());
        Ok(())
    }
}

#[derive(Default)]
pub struct BytesDownloader {
    pub body: Mutex<Vec<u8>>,
    pub urls: Mutex<Vec<String>>,
}

impl Downloader for BytesDownloader {
    fn get(&self, url: &str) -> Result<Vec<u8>, DepsError> {
        self.urls
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(url.to_string());
        Ok(self
            .body
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone())
    }
}

pub struct ScriptedHttp {
    pub response: Mutex<HttpResponse>,
}

impl HttpGet for ScriptedHttp {
    fn get(&self, _url: &str, _headers: &[(&str, &str)]) -> Result<HttpResponse, DepsError> {
        Ok(self
            .response
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone())
    }
}

pub struct ScriptedChild {
    lines: Mutex<VecDeque<String>>,
    alive: Mutex<bool>,
}

impl ScriptedChild {
    pub fn new(lines: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            lines: Mutex::new(lines.into_iter().map(Into::into).collect()),
            alive: Mutex::new(true),
        }
    }
}

impl ChildProcess for ScriptedChild {
    fn try_line(&mut self) -> Result<Option<String>, DepsError> {
        Ok(self
            .lines
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .pop_front())
    }

    fn running(&mut self) -> bool {
        let alive = *self.alive.lock().unwrap_or_else(|err| err.into_inner());
        let pending = !self
            .lines
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .is_empty();
        alive && pending
    }

    fn kill(&mut self) -> Result<(), DepsError> {
        *self.alive.lock().unwrap_or_else(|err| err.into_inner()) = false;
        self.lines
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clear();
        Ok(())
    }
}

#[derive(Default)]
pub struct ScriptedSpawner {
    lines: Mutex<Vec<Vec<String>>>,
    calls: Mutex<Vec<CommandRequest>>,
}

impl ScriptedSpawner {
    pub fn push_run(&self, lines: &[&str]) {
        self.lines
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(lines.iter().map(|line| (*line).to_string()).collect());
    }

    pub fn calls(&self) -> Vec<CommandRequest> {
        self.calls
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }
}

impl ProcessSpawner for ScriptedSpawner {
    fn spawn(&self, command: &CommandRequest) -> Result<Box<dyn ChildProcess>, DepsError> {
        self.calls
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .push(command.clone());
        let mut queue = self.lines.lock().unwrap_or_else(|err| err.into_inner());
        let lines = if queue.is_empty() {
            Vec::new()
        } else {
            queue.remove(0)
        };
        Ok(Box::new(ScriptedChild::new(lines)))
    }
}

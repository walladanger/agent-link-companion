use std::time::Duration;

/// Agent processes do not restart unless a caller opts in.
/// The hub's own Task Scheduler task is separate and always restarts (see [`crate::task`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum RestartPolicy {
    #[default]
    Never,
    OnFailure {
        max_restarts: u32,
        initial_backoff: Duration,
        max_backoff: Duration,
        multiplier: u32,
    },
}

impl RestartPolicy {
    /// Exponential backoff used when a caller turns restarts on.
    /// Three restarts, starting at 1s and capped at 30s.
    pub fn on_failure_default() -> Self {
        Self::OnFailure {
            max_restarts: 3,
            initial_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(30),
            multiplier: 2,
        }
    }

    /// `attempt` is 1 for the first retry.
    pub fn delay_for_attempt(&self, attempt: u32) -> Option<Duration> {
        match self {
            Self::Never => None,
            Self::OnFailure {
                max_restarts,
                initial_backoff,
                max_backoff,
                multiplier,
            } => {
                if attempt == 0 || attempt > *max_restarts {
                    None
                } else {
                    Some(backoff_delay(
                        attempt,
                        *initial_backoff,
                        *max_backoff,
                        *multiplier,
                    ))
                }
            }
        }
    }
}

pub fn backoff_delay(attempt: u32, initial: Duration, max: Duration, multiplier: u32) -> Duration {
    let factor = multiplier.max(1) as u128;
    let mut millis = initial.as_millis();
    let mut step = 1u32;
    while step < attempt {
        millis = millis.saturating_mul(factor);
        step += 1;
    }
    Duration::from_millis(millis.min(max.as_millis()) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_does_not_restart() {
        assert!(RestartPolicy::default().delay_for_attempt(1).is_none());
    }

    #[test]
    fn backoff_doubles_and_caps() {
        let initial = Duration::from_millis(100);
        let max = Duration::from_millis(250);
        assert_eq!(
            backoff_delay(1, initial, max, 2),
            Duration::from_millis(100)
        );
        assert_eq!(
            backoff_delay(2, initial, max, 2),
            Duration::from_millis(200)
        );
        assert_eq!(
            backoff_delay(3, initial, max, 2),
            Duration::from_millis(250)
        );
        let policy = RestartPolicy::OnFailure {
            max_restarts: 2,
            initial_backoff: initial,
            max_backoff: max,
            multiplier: 2,
        };
        assert!(policy.delay_for_attempt(3).is_none());
    }
}

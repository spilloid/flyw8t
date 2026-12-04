use std::ffi::OsString;

pub const FINISH: &str = "--finish-windows-setup";
pub const NO_BACKGROUND_TERMINAL: &str = "--no-background-terminal";

#[derive(Debug, PartialEq, Eq)]
pub enum SetupMode {
    Interactive,
    Elevated { background_terminal: bool },
    Quiet { background_terminal: bool },
}

impl SetupMode {
    pub fn parse(args: impl IntoIterator<Item = OsString>) -> Option<Self> {
        let mut args = args.into_iter();
        let Some(mode) = args.next() else {
            return Some(Self::Interactive);
        };
        let background_terminal = match args.next() {
            None => true,
            Some(arg) if arg == NO_BACKGROUND_TERMINAL && args.next().is_none() => false,
            Some(_) => return None,
        };
        if mode == FINISH {
            Some(Self::Elevated {
                background_terminal,
            })
        } else if mode == "--quiet" || mode == "/quiet" {
            Some(Self::Quiet {
                background_terminal,
            })
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_setup_invocations_bypass_normal_cli_parsing() {
        let parse = |args: &[&str]| SetupMode::parse(args.iter().map(OsString::from));
        assert_eq!(parse(&[]), Some(SetupMode::Interactive));
        assert_eq!(
            parse(&[FINISH]),
            Some(SetupMode::Elevated {
                background_terminal: true
            })
        );
        assert_eq!(
            parse(&[FINISH, NO_BACKGROUND_TERMINAL]),
            Some(SetupMode::Elevated {
                background_terminal: false
            })
        );
        for quiet in ["--quiet", "/quiet"] {
            assert_eq!(
                parse(&[quiet]),
                Some(SetupMode::Quiet {
                    background_terminal: true
                })
            );
            assert_eq!(
                parse(&[quiet, NO_BACKGROUND_TERMINAL]),
                Some(SetupMode::Quiet {
                    background_terminal: false
                })
            );
        }
        for args in [
            &["--quiet", FINISH][..],
            &[NO_BACKGROUND_TERMINAL, "--quiet"],
            &["--quiet", NO_BACKGROUND_TERMINAL, "--unknown"],
            &["status"],
            &["--help"],
            &["/quietly"],
        ] {
            assert_eq!(parse(args), None, "{args:?}");
        }
    }
}

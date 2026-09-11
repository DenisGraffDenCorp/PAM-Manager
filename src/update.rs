use std::env;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UpdateError {
    RepositoryUnavailable,
    MissingCommand(&'static str),
    LaunchFailed(String),
    InstallFailed,
}

impl fmt::Display for UpdateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RepositoryUnavailable => write!(formatter, "canonical repository is unavailable"),
            Self::MissingCommand(command) => {
                write!(formatter, "required command is missing: {command}")
            }
            Self::LaunchFailed(error) => write!(formatter, "unable to launch Cargo: {error}"),
            Self::InstallFailed => write!(formatter, "Cargo install failed"),
        }
    }
}

impl std::error::Error for UpdateError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpdateCommand {
    pub program: PathBuf,
    pub arguments: Vec<String>,
}

pub trait UpdateRunner {
    fn find_command(&self, name: &'static str) -> Option<PathBuf>;
    fn run(&self, command: &UpdateCommand) -> Result<bool, UpdateError>;
}

pub struct SystemUpdateRunner;

impl UpdateRunner for SystemUpdateRunner {
    fn find_command(&self, name: &'static str) -> Option<PathBuf> {
        env::var_os("PATH").and_then(|paths| {
            env::split_paths(&paths)
                .map(|directory| directory.join(name))
                .find(|path| path.is_file())
        })
    }

    fn run(&self, command: &UpdateCommand) -> Result<bool, UpdateError> {
        Command::new(&command.program)
            .args(&command.arguments)
            .status()
            .map(|status| status.success())
            .map_err(|error| UpdateError::LaunchFailed(error.to_string()))
    }
}

pub fn canonical_repository() -> Option<&'static str> {
    option_env!("CARGO_PKG_REPOSITORY").filter(|value| !value.trim().is_empty())
}

pub fn update_from_repository(
    repository: Option<&str>,
    runner: &dyn UpdateRunner,
) -> Result<(), UpdateError> {
    let repository = repository
        .filter(|value| !value.trim().is_empty())
        .ok_or(UpdateError::RepositoryUnavailable)?;
    let cargo = runner
        .find_command("cargo")
        .ok_or(UpdateError::MissingCommand("cargo"))?;
    runner
        .find_command("git")
        .ok_or(UpdateError::MissingCommand("git"))?;
    let command = update_command(cargo, repository);
    if runner.run(&command)? {
        Ok(())
    } else {
        Err(UpdateError::InstallFailed)
    }
}

fn update_command(cargo: impl AsRef<Path>, repository: &str) -> UpdateCommand {
    UpdateCommand {
        program: cargo.as_ref().to_path_buf(),
        arguments: vec![
            "install".into(),
            "--git".into(),
            repository.into(),
            "--locked".into(),
            "--force".into(),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct FakeRunner {
        cargo: bool,
        git: bool,
        succeeds: bool,
        command: RefCell<Option<UpdateCommand>>,
    }

    impl UpdateRunner for FakeRunner {
        fn find_command(&self, name: &'static str) -> Option<PathBuf> {
            match name {
                "cargo" if self.cargo => Some("/test/bin/cargo".into()),
                "git" if self.git => Some("/test/bin/git".into()),
                _ => None,
            }
        }

        fn run(&self, command: &UpdateCommand) -> Result<bool, UpdateError> {
            self.command.replace(Some(command.clone()));
            Ok(self.succeeds)
        }
    }

    fn successful_runner() -> FakeRunner {
        FakeRunner {
            cargo: true,
            git: true,
            succeeds: true,
            command: RefCell::new(None),
        }
    }

    #[test]
    fn update_uses_cargo_arguments_without_shell_interpolation() {
        let runner = successful_runner();
        update_from_repository(Some("https://github.com/example/project"), &runner).unwrap();
        assert_eq!(
            runner.command.into_inner().unwrap(),
            UpdateCommand {
                program: "/test/bin/cargo".into(),
                arguments: [
                    "install",
                    "--git",
                    "https://github.com/example/project",
                    "--locked",
                    "--force"
                ]
                .map(str::to_owned)
                .into()
            }
        );
    }

    #[test]
    fn package_metadata_contains_the_canonical_repository() {
        assert_eq!(
            canonical_repository(),
            Some("https://github.com/DenisGraffDenCorp/PAM-Manager")
        );
    }

    #[test]
    fn missing_tools_and_repository_are_reported_before_launch() {
        let runner = successful_runner();
        assert_eq!(
            update_from_repository(None, &runner),
            Err(UpdateError::RepositoryUnavailable)
        );
        let missing = FakeRunner {
            cargo: false,
            ..successful_runner()
        };
        assert_eq!(
            update_from_repository(Some("https://example.invalid/repository"), &missing),
            Err(UpdateError::MissingCommand("cargo"))
        );
    }

    #[test]
    fn failed_install_is_returned_without_modifying_the_running_process() {
        let runner = FakeRunner {
            succeeds: false,
            ..successful_runner()
        };
        assert_eq!(
            update_from_repository(Some("https://example.invalid/repository"), &runner),
            Err(UpdateError::InstallFailed)
        );
    }
}

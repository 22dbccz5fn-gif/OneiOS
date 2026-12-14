use std::{
    path::PathBuf,
    process::{Command, ExitCode},
};

use clap::{Parser, Subcommand, ValueEnum};

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Transport {
    NativeUsb,
    HostedAdb,
}

#[derive(Debug, Parser)]
#[command(version, about = "A52s port debug entry point; delegates to upstream tools")]
struct Cli {
    /// Boot path being debugged. Required to avoid using the wrong transport.
    #[arg(long, global = true, value_enum)]
    transport: Option<Transport>,

    #[command(subcommand)]
    command: Action,
}

#[derive(Debug, Subcommand)]
enum Action {
    /// Decode persistent native boot slots or collect the hosted guest console.
    BootLog {
        /// Arguments passed unchanged to the selected upstream tool.
        #[arg(trailing_var_arg = true)]
        args: Vec<String>,
    },
    /// Symbolize an already captured panic log with oneios-tool.
    Panic {
        /// Existing text log containing the panic. No log is uploaded or modified.
        #[arg(long)]
        log: PathBuf,
        /// Additional oneios-tool `log panic` options.
        #[arg(trailing_var_arg = true)]
        args: Vec<String>,
    },
    /// Read one log or follow the live console over the selected transport.
    Log {
        /// Follow the live console (requires the native USB logger or adb).
        #[arg(long)]
        follow: bool,
        /// Hosted log filename under /data/local/tmp/oneios/logs.
        #[arg(long, default_value = "xnuhost.log")]
        file: String,
        /// Additional arguments passed to oneios-tool for a one-shot read.
        #[arg(trailing_var_arg = true)]
        args: Vec<String>,
    },
    /// Send a command to the native USB UDP control service.
    Ctl {
        #[arg(trailing_var_arg = true)]
        args: Vec<String>,
    },
    /// Delegate image staging and phone checks to oneios-tool.
    Phone {
        #[arg(trailing_var_arg = true)]
        args: Vec<String>,
    },
}

fn run(command: &mut Command) -> ExitCode {
    match command.status() {
        Ok(status) => ExitCode::from(status.code().unwrap_or(1) as u8),
        Err(error) => {
            eprintln!("a52s-dev: could not start upstream command: {error}");
            ExitCode::FAILURE
        }
    }
}

fn need_transport(transport: Option<Transport>) -> Result<Transport, ExitCode> {
    transport.ok_or_else(|| {
        eprintln!("a52s-dev: pass --transport native-usb or --transport hosted-adb");
        ExitCode::from(2)
    })
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let transport = match need_transport(cli.transport) {
        Ok(value) => value,
        Err(code) => return code,
    };

    match cli.command {
        Action::BootLog { args } => match transport {
            Transport::NativeUsb => run(Command::new("op10tool").arg("bootlog").args(args)),
            Transport::HostedAdb => {
                let mut cmd = Command::new("oneios-tool");
                cmd.args(["phone", "log", "--file", "xnuhost"]);
                cmd.args(args);
                run(&mut cmd)
            }
        },
        Action::Panic { log, args } => {
            let mut cmd = Command::new("oneios-tool");
            cmd.args(["log", "panic"]).arg(log).args(args);
            run(&mut cmd)
        }
        Action::Log { follow, file, args } => {
            if follow {
                match transport {
                    Transport::NativeUsb => {
                        let root = std::env::var_os("IOSPLUS10_ROOT")
                            .map(PathBuf::from)
                            .unwrap_or_else(|| PathBuf::from("../iOSPlus10"));
                        let script = root.join("scripts/debug/usblog.sh");
                        if !script.is_file() {
                            eprintln!(
                                "a52s-dev: native live logging needs iOSPlus10 scripts/debug/usblog.sh; set IOSPLUS10_ROOT to that checkout"
                            );
                            return ExitCode::FAILURE;
                        }
                        let mut cmd = Command::new("bash");
                        cmd.arg(script).args(args);
                        run(&mut cmd)
                    }
                    Transport::HostedAdb => {
                        if !file.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) {
                            eprintln!("a52s-dev: --file must be a simple log filename");
                            return ExitCode::from(2);
                        }
                        let path = format!("/data/local/tmp/oneios/logs/{file}");
                        let command = format!("tail -F {path}");
                        run(Command::new("adb").args(["exec-out", "su", "-c"]).arg(command))
                    }
                }
            } else {
                let mut cmd = Command::new("oneios-tool");
                cmd.args(["phone", "log", "--file", &file]).args(args);
                run(&mut cmd)
            }
        }
        Action::Ctl { args } => match transport {
            Transport::NativeUsb => run(Command::new("op10tool").arg("ctl").args(args)),
            Transport::HostedAdb => {
                eprintln!(
                    "a52s-dev: OneiOS uses its adb log/control flow; the op10tool UDP control service is native-USB only"
                );
                ExitCode::from(2)
            }
        },
        Action::Phone { args } => match transport {
            Transport::HostedAdb => run(Command::new("oneios-tool").arg("phone").args(args)),
            Transport::NativeUsb => {
                eprintln!("a52s-dev: phone staging is delegated to oneios-tool and requires hosted-adb transport");
                ExitCode::from(2)
            }
        },
    }
}

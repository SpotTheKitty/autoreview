// Qualification-only launcher. The runtime receives an installed Codex binary
// with a loopback URL and a synthetic credential. No operator config is used.
use std::io::{Read, Write};
use std::{env, fs, io, process::Command, thread, time::Duration};

fn run(command: &mut Command) -> ! {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        panic!("unable to exec test program: {}", command.exec());
    }
    #[cfg(windows)]
    std::process::exit(command.status().unwrap().code().unwrap_or(1));
}

// Keep the connection open for the lifetime of this descendant. Its parent
// announces readiness only after the test server has accepted the connection.
fn observe_descendant() {
    let origin = env!("TEST_URL").strip_prefix("http://").unwrap().strip_suffix("/v1").unwrap();
    let mut socket = std::net::TcpStream::connect(origin).unwrap();
    write!(socket, "GET /descendant HTTP/1.1\r\nHost: {origin}\r\nConnection: close\r\n\r\n").unwrap();
    let mut reader = io::BufReader::new(socket);
    let mut status = String::new();
    io::BufRead::read_line(&mut reader, &mut status).unwrap();
    assert!(status.starts_with("HTTP/1.1 200 "));
    io::stdout().write_all(b"+").unwrap();
    io::stdout().flush().unwrap();
    io::copy(&mut reader, &mut io::sink()).unwrap();
}

fn spawn_descendant() {
    let mut child = Command::new(env::current_exe().unwrap())
        .arg("descendant")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .spawn().unwrap();
    let mut ready = [0];
    child.stdout.take().unwrap().read_exact(&mut ready).unwrap();
    assert_eq!(&ready, b"+");
}

// Hold the synthetic operator lock across the genuine OAuth reply. A second
// open through the staged home must encounter that same kernel lock.
fn hold_file_login() {
    use std::fs::OpenOptions;
    use std::path::Path;
    let external = Path::new(env!("TEST_BEHAVIOR")).parent().unwrap().join("operator-home/.codex");
    let runtime = fs::read_to_string(env!("TEST_RUNTIME")).unwrap();
    let mut open = OpenOptions::new();
    open.read(true).write(true);
    let holder = open.create(true).truncate(false).open(external.join("auth.lock")).unwrap();
    holder.lock().unwrap();
    let before = fs::read(external.join("auth.json")).unwrap();
    let private = open.create(false).open(Path::new(&runtime).join("codex/auth.lock")).unwrap();
    assert!(matches!(private.try_lock(), Err(fs::TryLockError::WouldBlock)),
            "private Codex home must contend on the held operator lock");
    println!("held");
    io::stdout().flush().unwrap();
    io::stdin().read_exact(&mut [0u8]).unwrap();
    assert!(fs::read(external.join("auth.json")).unwrap() == before,
            "Codex persisted credentials before the operator released the lock");
}
#[cfg(windows)]
fn measure_native(args: &[std::ffi::OsString]) -> ! {
    use std::os::windows::io::AsRawHandle;
    #[repr(C)]
    #[derive(Default)]
    struct Counters {
        cb: u32,
        faults: u32,
        peak_working_set: usize,
        rest: [usize; 7],
    }
    #[link(name = "psapi")]
    extern "system" {
        fn GetProcessMemoryInfo(
            process: *mut std::ffi::c_void,
            counters: *mut Counters,
            size: u32,
        ) -> i32;
    }
    let mut child = Command::new(&args[1]).args(&args[2..]).spawn().unwrap();
    let mut peak = 0;
    let status = loop {
        let mut counters = Counters::default();
        let size = std::mem::size_of::<Counters>() as u32;
        // Read the kernel-maintained process peak while the child handle is live.
        if unsafe { GetProcessMemoryInfo(child.as_raw_handle(), &mut counters, size) } != 0 {
            peak = peak.max(counters.peak_working_set);
        }
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        thread::sleep(Duration::from_millis(20));
    };
    fs::write(env!("TEST_RSS"), peak.to_string()).unwrap();
    std::process::exit(status.code().unwrap_or(1));
}

#[cfg(windows)]
fn interrupt_in_private_console(args: &[std::ffi::OsString]) -> ! {
    use std::os::windows::process::CommandExt;
    #[link(name = "kernel32")]
    extern "system" {
        fn GenerateConsoleCtrlEvent(event: u32, group: u32) -> i32;
        fn GetConsoleProcessList(processes: *mut u32, count: u32) -> u32;
        fn SetConsoleCtrlHandler(handler: Option<extern "system" fn(u32) -> i32>, add: i32) -> i32;
    }
    if args[0] == "interrupt-console" {
        run(Command::new(env::current_exe().unwrap())
            .creation_flags(0x10) // CREATE_NEW_CONSOLE
            .arg("send-interrupt")
            .args(&args[1..]));
    }
    let ctrl_c = args[1] == "SIGINT";
    assert!(ctrl_c || args[1] == "SIGBREAK");
    // Refuse to drive a shared or missing console, including a manual invocation.
    let mut attached_pid = 0;
    assert_eq!(unsafe { GetConsoleProcessList(&mut attached_pid, 1) }, 1);
    assert_eq!(attached_pid, std::process::id());
    // A runner shell can ignore Ctrl+C and pass that attribute to descendants,
    // even across CREATE_NEW_CONSOLE. Model an interactive foreground console.
    assert_ne!(unsafe { SetConsoleCtrlHandler(None, 0) }, 0);
    static RECEIVED_CTRL_C: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    extern "system" fn keep_driver_alive(event: u32) -> i32 {
        if event == 0 {
            RECEIVED_CTRL_C.store(true, std::sync::atomic::Ordering::Release);
        }
        i32::from(event == 0)
    }
    assert_ne!(unsafe { SetConsoleCtrlHandler(Some(keep_driver_alive), 1) }, 0);
    let mut command = Command::new(&args[2]);
    if !ctrl_c {
        command.creation_flags(0x200); // CREATE_NEW_PROCESS_GROUP disables Ctrl+C.
    }
    let mut child = command.args(&args[3..]).spawn().unwrap();
    for _ in 0..1200 {
        if std::path::Path::new(env!("TEST_READY")).exists() {
            let (event, group) = if ctrl_c { (0, 0) } else { (1, child.id()) };
            assert_ne!(unsafe { GenerateConsoleCtrlEvent(event, group) }, 0);
            break;
        }
        if let Some(status) = child.try_wait().unwrap() {
            std::process::exit(status.code().unwrap_or(1));
        }
        thread::sleep(Duration::from_millis(50));
    }
    let status = child.wait().unwrap();
    if ctrl_c {
        assert!(RECEIVED_CTRL_C.load(std::sync::atomic::Ordering::Acquire), "private console did not receive Ctrl+C");
    }
    std::process::exit(status.code().unwrap_or(1));
}
fn main() {
    let mut args: Vec<_> = env::args_os().skip(1).collect();
    if args.first().is_some_and(|a| a == "hold-file-login") {
        return hold_file_login();
    }
    let exe = env::current_exe().unwrap();
    #[cfg(windows)]
    if args.first().is_some_and(|a| a == "measure-native") {
        measure_native(&args);
    }
    #[cfg(windows)]
    if args
        .first()
        .is_some_and(|a| a == "interrupt-console" || a == "send-interrupt")
    {
        interrupt_in_private_console(&args);
    }
    if exe.file_stem().unwrap() == "git" {
        let mode = fs::read_to_string(env!("TEST_BEHAVIOR")).unwrap_or_default();
        if args.iter().any(|a| a == "--patch") && args.iter().any(|a| a == "--numstat")
            && (mode == "local-staged-interrupt" && args.iter().any(|a| a == "--cached")
                || mode == "local-working-interrupt" && !args.iter().any(|a| a == "--cached"))
        {
            // The operator signals only the reviewer. Keep an actual Git diff
            // and its writer alive after enough ordinary bytes have reached the pipe.
            let mut producer = Command::new(env!("TEST_GIT")).args(&args)
                .stdout(std::process::Stdio::piped()).spawn().unwrap();
            let mut pipe = producer.stdout.take().unwrap();
            let mut sink = io::stdout().lock();
            let size = 100 * 1024;
            assert_eq!(io::copy(&mut (&mut pipe).take(size), &mut sink).unwrap(), size);
            sink.flush().unwrap();
            fs::write(env!("TEST_READY"), format!("{} {}", std::process::id(), producer.id())).unwrap();
            thread::sleep(Duration::from_secs(20));
            fs::write(env!("TEST_READY"), "producer resumed").unwrap();
            io::copy(&mut pipe, &mut sink).unwrap();
            std::process::exit(producer.wait().unwrap().code().unwrap_or(1));
        }
        if mode == "capture-interrupt"
            && args.windows(2).any(|pair| pair[0] == "cat-file" && pair[1] == "blob")
        {
            fs::write(env!("TEST_READY"), "reading committed archive").unwrap();
            thread::sleep(Duration::from_secs(60));
        }
        run(Command::new(env!("TEST_GIT")).args(args));
    }
    if exe
        .file_stem()
        .unwrap()
        .to_string_lossy()
        .ends_with("-probe")
    {
        let kind = fs::read_to_string(env!("TEST_BEHAVIOR")).unwrap();
        let pi = exe.file_stem().unwrap() == "pi-probe";
        if args.first().is_some_and(|a| a == "--version") {
            println!(
                "{}",
                if kind == "print-old" {
                    "0.1.0"
                } else if pi {
                    "0.79.0"
                } else {
                    "2.1.296"
                }
            );
        } else if args.first().is_some_and(|a| a == "--help") {
            println!(
                "--safe-mode --setting-sources --strict-mcp-config --disallowedTools --tools --thinking --print --no-approve --no-session --no-context-files --no-extensions --no-skills --no-prompt-templates --no-themes --no-tools"
            );
        } else {
            fs::write(env!("TEST_READY"), "started").unwrap();
            if kind == "print-timeout" {
                thread::sleep(Duration::from_secs(30));
            }
            std::process::exit(124);
        }
        return;
    }
    if args.first().is_some_and(|a| a == "descendant") {
        return observe_descendant();
    }
    let behavior = fs::read_to_string(env!("TEST_BEHAVIOR")).unwrap();
    let vendor_command = || {
        let mut cmd = Command::new(env!("TEST_CODEX"));
        if behavior.starts_with("login-") {
            let origin = env!("TEST_URL").strip_suffix("/v1").unwrap();
            cmd.args(["-c",&format!("chatgpt_base_url=\"{origin}/backend-api/\"")]);
            cmd.env("CODEX_REFRESH_TOKEN_URL_OVERRIDE",format!("{origin}/oauth/token"));
        }
        cmd
    };
    // On Linux the production preflight runs the selected installation in the
    // minimal sandbox. Qualify the real installed executable at its own path.
    let exec_help = args.len() == 2 && args[0] == "exec" && args[1] == "--help";
    if behavior.starts_with("os-keyring-stock-") {
        // The refused route can check CLI capabilities but must never run an
        // authenticated review or a credential-changing command.
        let sandbox_version = args.first().is_some_and(|a| a == "sandbox")
            && args.split(|a| a == "--").nth(1).is_some_and(|a| a.len() == 2 && a[1] == "--version");
        if !(exec_help || args == ["--version"] || sandbox_version) {
            fs::write(env!("TEST_READY"), "unexpected keyring command").unwrap();
        }
    }
    if exec_help || (behavior.starts_with("login-") && !args.iter().any(|a| a == "exec")) {
        let home = std::path::PathBuf::from(env::var_os("CODEX_HOME").unwrap());
        assert!(!home.join("auth.json").exists(), "credentialed Codex preflight");
        assert!(!home.join("config.toml").exists(), "configured Codex preflight");
        assert!(env::var_os("CODEX_API_KEY").is_none());
    }
    if args.first().is_some_and(|a| a == "sandbox") {
        let i = args.iter().position(|s| s == "--").unwrap();
        args[i + 1] = env!("TEST_CODEX").into();
        let observed = vendor_command()
            .args(args)
            .output()
            .unwrap();
        std::io::stdout().write_all(&observed.stdout).unwrap();
        let mut log = fs::File::create(env!("TEST_DIAG")).unwrap();
        log.write_all(b"sandbox preflight: ").unwrap();
        log.write_all(&observed.stderr).unwrap();
        std::process::exit(observed.status.code().unwrap_or(1));
    }
    if exec_help || !args.iter().any(|a| a == "exec") {
        fs::write(env!("TEST_DIAG"), "preflight").unwrap();
        let status = vendor_command()
            .args(args)
            .status()
            .unwrap();
        if exec_help && status.success() && behavior.starts_with("os-keyring-stock-") {
            fs::OpenOptions::new().write(true).create_new(true).open(env!("TEST_READY"))
                .unwrap().write_all(b"keyring exec help").unwrap();
        }
        fs::write(env!("TEST_DIAG"), format!("preflight {status}")).unwrap();
        std::process::exit(status.code().unwrap_or(1));
    }
    fs::write(env!("TEST_DIAG"), "exec").unwrap();
    if behavior.starts_with("login-file") || behavior == "login-subscription" {
        assert!(!args.iter().any(|a| a == "--ignore-user-instructions"));
    }
    if behavior.starts_with("os-keyring-") {
        assert!(args.iter().any(|a| a == "--ignore-user-instructions"));
    }
    if behavior.starts_with("login-file") || behavior == "login-subscription" || behavior.ends_with("-saved") {
        assert!(env::var_os("CODEX_API_KEY").is_none());
    } else { assert_eq!(env::var("CODEX_API_KEY").unwrap(), "fixture"); }
    if let Some(case) = behavior.strip_prefix("login-namespace-") {
        let store = case.split_once('-').unwrap().0;
        use std::path::Path;
        let fixture_root = Path::new(env!("TEST_BEHAVIOR")).parent().unwrap();
        let external = fixture_root.join("operator-home").join(".codex").canonicalize().unwrap();
        let active = std::path::PathBuf::from(env::var_os("CODEX_HOME").unwrap()).canonicalize().unwrap();
        let store_flag = format!("cli_auth_credentials_store=\"{store}\"");
        assert!(args.iter().any(|a| a == store_flag.as_str()));
        assert!(args.iter().any(|a| a == "--ignore-user-config"));
        assert!(args.iter().any(|a| a == "--ignore-rules"));
        let schema = args.iter().position(|a| a == "--output-schema").unwrap();
        let runtime = Path::new(&args[schema + 1]).parent().unwrap();
        for key in ["HOME", "USERPROFILE"] {
            assert_eq!(std::path::PathBuf::from(env::var_os(key).unwrap()), runtime.join("home"));
        }
        assert_eq!(env::current_dir().unwrap().canonicalize().unwrap(), runtime.join("workspace").canonicalize().unwrap());
        for (key, dir) in [("sqlite_home", "state"), ("log_dir", "log")] {
            let quoted = runtime.join(dir).to_string_lossy().replace('\\', "\\\\");
            let flag = format!("{key}=\"{quoted}\"");
            assert!(args.iter().any(|arg| arg == flag.as_str()));
        }
        let external_home = matches!(store, "keyring" | "auto");
        assert_eq!(args.iter().any(|a| a == "--ignore-user-instructions"), external_home);
        if external_home {
            assert_eq!(active, external);
            fs::write(env!("TEST_READY"), store).unwrap();
            std::process::exit(1);
        }
        assert_eq!(store, "ephemeral");
        assert_eq!(active, runtime.join("codex").canonicalize().unwrap());
        assert!(!active.join("auth.json").exists());
    } else if behavior.starts_with("login-") {
        let private = std::path::PathBuf::from(env::var_os("CODEX_HOME").unwrap());
        assert!(fs::symlink_metadata(private.join("auth.json")).unwrap().file_type().is_symlink());
        assert!(!private.join("config.toml").exists());
    }
    assert!(env::var_os("AUTOREVIEW_UNRELATED_SECRET").is_none());
    // v0.12.0 appends system directories to its reviewer's PATH. All native
    // launches must preserve the Python-free environment supplied by the test.
    if behavior != "access-explicit-reference" {
        assert!(env::split_paths(&env::var_os("PATH").unwrap()).all(|d| {
            ["python", "python3", "python.exe", "python3.exe"]
                .iter()
                .all(|p| !d.join(p).exists())
        }));
    }
    if behavior == "clean" {
        // Exec can advertise cached search even if the root CLI flag is lost.
        assert!(args.iter().take_while(|a| *a != "exec").any(|a| a == "--search"));
    }
    if behavior == "access-retry" {
        assert!(args.iter().any(|a| a == "service_tier=\"flex\""));
        assert!(args.windows(2).any(|pair| pair[0] == "-c" && pair[1] == r#"web_search="disabled""#));
        assert!(!args.iter().any(|a| a == "--search"));
    }
    if behavior == "auth-terminal" || behavior == "auth-repeated" {
        if behavior == "auth-terminal" {
            print!(r#"{{"type":"error","message":"invalid "#);
            io::stdout().flush().unwrap();
            thread::sleep(Duration::from_millis(100));
            println!(r#"API key"}}"#);
        } else {
            for _ in 0..3 { eprintln!("401 Unauthorized"); }
        }
        thread::sleep(Duration::from_secs(60));
        return;
    }
    if behavior == "timeout" || behavior == "interrupt" {
        if behavior == "timeout" {
            print!("unterminated-synthetic-row");
            io::stdout().flush().unwrap();
        }
        io::stdin().read_to_end(&mut Vec::new()).unwrap();
        spawn_descendant();
        fs::write(env!("TEST_READY"), "started").unwrap();
        thread::sleep(Duration::from_secs(30));
        return;
    }
    if behavior == "stream-stalled" {
        spawn_descendant();
        println!("{{\"type\":\"item.completed\",\"item\":{{\"type\":\"agent_message\",\"text\":\"{}\"}}}}", "x雪".repeat(500_000));
        io::stdout().flush().unwrap();
        fs::write(env!("TEST_READY"), "large row written").unwrap();
        thread::sleep(Duration::from_secs(30));
        return;
    }
    let schema = args.iter().position(|a| a == "--output-schema").unwrap() + 1;
    let runtime = std::path::Path::new(&args[schema]).parent().unwrap();
    #[cfg(target_os = "macos")]
    if let Some(store) = behavior.strip_prefix("os-keyring-").and_then(|s| s.strip_suffix("-saved"))
    {
        // Bind the status comparison to the homes and store used by this vendor exec.
        let root = std::path::Path::new(env!("TEST_BEHAVIOR")).parent().unwrap();
        let codex_home = std::path::PathBuf::from(env::var_os("CODEX_HOME").unwrap());
        let expected = root.join("operator-home/.codex").canonicalize().unwrap();
        assert!(codex_home.canonicalize().unwrap() == expected);
        for key in ["HOME", "USERPROFILE"] {
            assert!(std::path::PathBuf::from(env::var_os(key).unwrap()) == runtime.join("home"));
        }
        let store_flag = format!("cli_auth_credentials_store=\"{store}\"");
        assert!(args.iter().any(|arg| arg == store_flag.as_str()));
    }
    fs::write(env!("TEST_RUNTIME"), runtime.to_str().unwrap()).unwrap();
    if behavior == "multi-omit-final" {
        // Preserve a genuine completed event, but send its last message elsewhere.
        let index = args
            .iter()
            .position(|a| a == "--output-last-message")
            .unwrap()
            + 1;
        args[index] = std::path::Path::new(&args[index])
            .with_file_name("fixture-last.json")
            .into();
    }
    let mut cmd = vendor_command();
    let url = if behavior.starts_with("login-file-proxy-") {
        // Stop before inference unless the URL is our own loopback proxy.
        let listener = env!("TEST_URL").strip_prefix("http://").unwrap().strip_suffix("/v1").unwrap();
        let expected = format!("http://fixture-user:fixture-proxy-token@{listener}");
        assert!(env::var("HTTP_PROXY").ok().as_ref() == Some(&expected), "fixture proxy was not selected");
        if cfg!(target_os = "linux") || behavior == "login-file-proxy-disabled" {
            "http://responses-proxy.invalid/v1"
        } else {
            // Native macOS and Windows system discovery can authoritatively
            // select Direct before considering an environment proxy.
            env!("TEST_URL")
        }
    } else {
        env!("TEST_URL")
    };
    cmd.args(["-c", &format!("openai_base_url=\"{url}\"")]);
    cmd.args(args);
    if behavior == "stream" {
        spawn_descendant();
        eprintln!("diagnostic canary: unstructured-trace-canary");
        run(&mut cmd);
    }
    let observed = cmd.stdin(std::process::Stdio::inherit()).output().unwrap();
    if behavior == "malformed-billed" {
        println!("invalid JSON before the CLI's billed completion");
    }
    if behavior == "access-retry" && !observed.status.success() {
        // Deliver the actual denied attempt's diagnostics only on stderr.
        // The successful fallback has stdout, so its stage is distinguishable.
        std::io::stderr().write_all(&observed.stdout).unwrap();
        std::io::stderr().write_all(&observed.stderr).unwrap();
    } else {
        std::io::stdout().write_all(&observed.stdout).unwrap();
    }
    let mut diagnostics = fs::File::create(env!("TEST_DIAG")).unwrap();
    diagnostics.write_all(&observed.stdout).unwrap();
    diagnostics.write_all(&observed.stderr).unwrap();
    if behavior == "multi-exit-final" && observed.status.success() {
        std::process::exit(23);
    }
    std::process::exit(observed.status.code().unwrap_or(1));
}

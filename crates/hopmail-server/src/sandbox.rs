//! What each role may touch (ARC.14), as data, and putting it in force.
//!
//! Two walls, both of which a thread can only ever raise, and which every thread it starts is
//! behind:
//!
//! - **Landlock**: which files, no TCP or UDP ports at all, and no signals to or abstract sockets
//!   of anyone else.
//! - **seccomp**: which system calls. No role has one that starts a program, makes a socket for
//!   the network or looks into another process.
//!
//! A process is confined once it knows its settings, which come from the supervisor, and before it
//! reads anything else. There is no way to turn this off, and a kernel without Landlock can't run
//! the server.

use std::path::{Path, PathBuf};

use crate::role::{Own, Settings};

/// What a role may touch.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sandbox {
    /// Directories it may read, with all that's in them.
    pub read: Vec<PathBuf>,
    /// Directories it may read and change, with all that's in them.
    pub write: Vec<PathBuf>,
    /// System calls it may make, by group.
    pub calls: Vec<&'static [Call]>,
    /// Bytes of memory it may take, if that's limited.
    pub memory: Option<u64>,
}

impl Sandbox {
    /// The sandbox of a process with these settings.
    pub fn new(settings: &Settings) -> Self {
        match &settings.own {
            Own::Parse => Self {
                calls: vec![BASE],
                // Room for what's made of a message, and for a hostile one to be refused in.
                memory: Some((256 << 20) + 16 * settings.max_message),
                ..Self::default()
            },
            Own::Front(front) => {
                let ca = match &front.clients {
                    crate::tls::Clients::Anyone { .. } => None,
                    crate::tls::Clients::WithCertificate { ca } => Some(ca),
                };
                let files = [&front.tls.cert, &front.tls.key];
                Self {
                    read: directories(files.into_iter().chain(ca)),
                    calls: vec![BASE, READ, ACCEPT],
                    ..Self::default()
                }
            }
            Own::Store(store) => {
                let key = directories([&store.root_key]);
                let mut sandbox = Self {
                    write: vec![store.volume.clone()],
                    calls: vec![BASE, READ, WRITE],
                    ..Self::default()
                };
                if store.first_start {
                    sandbox.write.extend(key);
                } else {
                    sandbox.read = key;
                }
                sandbox
            }
        }
    }

    /// Confines this thread and all it starts from now on. Call it before there are others.
    pub fn apply(&self) -> Result<Enforced, String> {
        if let Some(memory) = self.memory {
            use rustix::process::{Resource, Rlimit, setrlimit};
            let limit = Rlimit {
                current: Some(memory),
                maximum: Some(memory),
            };
            setrlimit(Resource::Data, limit).map_err(|e| format!("limiting memory: {e}"))?;
        }
        let enforced = self.landlock().map_err(|e| format!("landlock: {e}"))?;
        for filter in self.filters()? {
            seccompiler::apply_filter(&filter).map_err(|e| format!("seccomp: {e}"))?;
        }
        Ok(enforced)
    }

    fn landlock(&self) -> Result<Enforced, String> {
        use landlock::{
            ABI, Access as _, AccessFs, AccessNet, Ruleset, RulesetAttr as _,
            RulesetCreatedAttr as _, RulesetStatus, Scope, path_beneath_rules,
        };
        // The newest that's in common kernels. An older one enforces what it knows.
        let abi = ABI::V6;
        // What isn't there can't be allowed. Whoever needs it will say that it's missing.
        let there = |paths: &[PathBuf]| -> Vec<PathBuf> {
            paths.iter().filter(|p| p.exists()).cloned().collect()
        };
        let status = Ruleset::default()
            .handle_access(AccessFs::from_all(abi))
            .and_then(|r| r.handle_access(AccessNet::from_all(abi)))
            .and_then(|r| r.scope(Scope::from_all(abi)))
            .and_then(Ruleset::create)
            .and_then(|r| {
                r.add_rules(path_beneath_rules(
                    there(&self.read),
                    // Without running what's there.
                    AccessFs::ReadFile | AccessFs::ReadDir,
                ))
            })
            .and_then(|r| {
                r.add_rules(path_beneath_rules(
                    there(&self.write),
                    AccessFs::from_all(abi) & !AccessFs::Execute & !AccessFs::IoctlDev,
                ))
            })
            .and_then(landlock::RulesetCreated::restrict_self)
            .map_err(|e| e.to_string())?;
        match status.ruleset {
            RulesetStatus::FullyEnforced => Ok(Enforced::Fully),
            RulesetStatus::PartiallyEnforced => Ok(Enforced::Partly),
            RulesetStatus::NotEnforced => Err("this kernel doesn't have it (Linux 5.13 or \
                 newer, with it turned on), and hopmail-server doesn't run without"
                .to_owned()),
        }
    }

    /// The system call filters. The first turns away `clone3`, whose flags can't be looked at, in a
    /// way that makes the C library use `clone`. The second allows what's listed, which doesn't
    /// include adding another filter, so it comes last.
    pub(crate) fn filters(&self) -> Result<[seccompiler::BpfProgram; 2], String> {
        use seccompiler::{SeccompAction, SeccompFilter};
        let arch = std::env::consts::ARCH;
        let target = arch.try_into().map_err(|e| format!("seccomp: {e}"))?;
        let filter = |rules, otherwise, matching| {
            SeccompFilter::new(rules, otherwise, matching, target)
                .and_then(seccompiler::BpfProgram::try_from)
                .map_err(|e| format!("seccomp: {e}"))
        };
        let rules = self.rules(arch).map_err(|e| format!("seccomp: {e}"))?;
        let eperm = SeccompAction::Errno(rustix::io::Errno::PERM.raw_os_error().unsigned_abs());
        let enosys = SeccompAction::Errno(rustix::io::Errno::NOSYS.raw_os_error().unsigned_abs());
        let clone3 = [(CLONE3, vec![])].into();
        Ok([
            filter(clone3, SeccompAction::Allow, enosys)?,
            filter(rules, eperm, SeccompAction::Allow)?,
        ])
    }

    fn rules(
        &self,
        arch: &str,
    ) -> Result<
        std::collections::BTreeMap<i64, Vec<seccompiler::SeccompRule>>,
        seccompiler::BackendError,
    > {
        use seccompiler::{SeccompCmpArgLen::Qword, SeccompCmpOp, SeccompCondition, SeccompRule};
        let calls = self.calls.iter().flat_map(|group| group.iter());
        let mut rules = std::collections::BTreeMap::new();
        for call in calls {
            let Some(number) = call.number(arch) else {
                continue;
            };
            let condition = |Bits { arg, mask, is }| {
                SeccompCondition::new(arg, Qword, SeccompCmpOp::MaskedEq(mask), is)
            };
            let one = |bits| SeccompRule::new(vec![condition(bits)?]);
            let rule = match call.only {
                Only::Any => vec![],
                Only::All(all) => {
                    let all: Result<_, _> = all.iter().copied().map(condition).collect();
                    vec![SeccompRule::new(all?)?]
                }
                Only::OneOf(arg, these) => {
                    let these = these.iter().map(|is| one(bits(arg, LOW, *is)));
                    these.collect::<Result<_, _>>()?
                }
                Only::Own(arg) => vec![one(bits(arg, LOW, std::process::id().into()))?],
            };
            rules.insert(number, rule);
        }
        Ok(rules)
    }
}

/// How much of Landlock the kernel knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Enforced {
    /// All that was asked for.
    Fully,
    /// It's older. Files are confined. What else Landlock would do is left to seccomp: no role can
    /// connect or listen, send to an address, or signal another process. Before Linux 6.2 a role
    /// can still empty a file that it may read.
    Partly,
}

/// The directories files are in, once each: a file that's replaced by renaming another over it, as
/// Kubernetes does with secrets, is then still readable. For a link that's the directory it's in
/// and the one it leads to, as with certbot's `live` and `archive`.
pub(crate) fn directories<'a>(files: impl IntoIterator<Item = &'a PathBuf>) -> Vec<PathBuf> {
    let mut all: Vec<PathBuf> = Vec::new();
    for file in files {
        let real = file.canonicalize().ok();
        let both = [Some(file.as_path()), real.as_deref()];
        let both = both.into_iter().flatten().filter_map(Path::parent);
        all.extend(both.map(Path::to_owned));
    }
    all.sort();
    all.dedup();
    all
}

/// A system call, by its number on each architecture: this crate has none of the crates that know
/// them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Call {
    /// Its name.
    pub name: &'static str,
    /// On `x86_64`.
    x86_64: i64,
    /// On `aarch64`, where the oldest calls were never there.
    aarch64: Option<i64>,
    only: Only,
}

/// For which arguments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Only {
    Any,
    /// If every one of these holds.
    All(&'static [Bits]),
    /// If this argument, an `int`, is one of these.
    OneOf(u8, &'static [u64]),
    /// If this argument is the process's own id.
    Own(u8),
}

/// The bits of `mask` in argument `arg` are `is`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Bits {
    arg: u8,
    mask: u64,
    is: u64,
}

const fn bits(arg: u8, mask: u64, is: u64) -> Bits {
    Bits { arg, mask, is }
}

impl Call {
    fn number(&self, arch: &str) -> Option<i64> {
        match arch {
            "x86_64" => Some(self.x86_64),
            "aarch64" => self.aarch64,
            _ => None,
        }
    }

    const fn only(mut self, only: Only) -> Self {
        self.only = only;
        self
    }
}

const fn call(name: &'static str, x86_64: i64, aarch64: i64) -> Call {
    Call {
        name,
        x86_64,
        aarch64: Some(aarch64),
        only: Only::Any,
    }
}

const fn x86_only(name: &'static str, x86_64: i64) -> Call {
    Call {
        name,
        x86_64,
        aarch64: None,
        only: Only::Any,
    }
}

const PROT_EXEC: u64 = 4;
const CLONE_THREAD: u64 = 0x0001_0000;
const AF_UNIX: u64 = 1;
/// The type of a socket, without its flags.
const SOCK_TYPE: u64 = 0xf;
/// A datagram socket could send to any other by its address, which a filter can't see.
const SOCK_STREAM: u64 = 1;
/// Copying a descriptor and its flags. Not `F_SETOWN` and `F_SETSIG`, which send any signal to any
/// process of the same user.
const FCNTL: &[u64] = &[
    0,    // F_DUPFD
    1,    // F_GETFD
    2,    // F_SETFD
    3,    // F_GETFL
    4,    // F_SETFL
    1030, // F_DUPFD_CLOEXEC
];
/// Not waiting for a socket, and nothing else of the many things `ioctl` does.
const FIONBIO: u64 = 0x5421;
/// A thread's name, and not whether the process can be dumped.
const PR_SET_NAME: u64 = 15;
/// Of an `int`, the upper half of the register means nothing.
const LOW: u64 = 0xffff_ffff;
const CLONE3: i64 = 435;

/// What every role needs: memory that's never code, threads but no processes, time, and the
/// descriptors it was given.
pub const BASE: &[Call] = &[
    call("read", 0, 63),
    call("write", 1, 64),
    call("readv", 19, 65),
    call("writev", 20, 66),
    call("close", 3, 57),
    call("fcntl", 72, 25).only(Only::OneOf(1, FCNTL)),
    call("ioctl", 16, 29).only(Only::All(&[bits(1, LOW, FIONBIO)])),
    call("dup", 32, 23),
    call("fstat", 5, 80),
    call("recvmsg", 47, 212),
    call("recvfrom", 45, 207),
    call("sendmsg", 46, 211),
    // As `send`, without an address.
    call("sendto", 44, 206).only(Only::All(&[bits(4, u64::MAX, 0)])),
    call("shutdown", 48, 210),
    call("getsockopt", 55, 209),
    call("socketpair", 53, 199).only(Only::All(&[
        bits(0, LOW, AF_UNIX),
        bits(1, SOCK_TYPE, SOCK_STREAM),
    ])),
    call("epoll_create1", 291, 20),
    call("epoll_ctl", 233, 21),
    x86_only("epoll_wait", 232),
    call("epoll_pwait", 281, 22),
    call("epoll_pwait2", 441, 441),
    call("eventfd2", 290, 19),
    x86_only("poll", 7),
    call("ppoll", 271, 73),
    call("futex", 202, 98),
    call("sched_yield", 24, 124),
    call("sched_getaffinity", 204, 123),
    call("clock_gettime", 228, 113),
    call("clock_getres", 229, 114),
    call("clock_nanosleep", 230, 115),
    call("nanosleep", 35, 101),
    call("gettimeofday", 96, 169),
    call("getrandom", 318, 278),
    call("mmap", 9, 222).only(Only::All(&[bits(2, PROT_EXEC, 0)])),
    call("mprotect", 10, 226).only(Only::All(&[bits(2, PROT_EXEC, 0)])),
    call("munmap", 11, 215),
    call("mremap", 25, 216),
    call("madvise", 28, 233),
    call("brk", 12, 214),
    call("membarrier", 324, 283),
    call("clone", 56, 220).only(Only::All(&[bits(0, CLONE_THREAD, CLONE_THREAD)])),
    call("clone3", CLONE3, CLONE3),
    call("set_robust_list", 273, 99),
    call("rseq", 334, 293),
    call("prctl", 157, 167).only(Only::All(&[bits(0, LOW, PR_SET_NAME)])),
    call("sigaltstack", 131, 132),
    call("rt_sigaction", 13, 134),
    call("rt_sigprocmask", 14, 135),
    call("rt_sigreturn", 15, 139),
    call("restart_syscall", 219, 128),
    call("gettid", 186, 178),
    call("getpid", 39, 172),
    // To end itself. The store and the supervisor run as the same user.
    call("tgkill", 234, 131).only(Only::Own(0)),
    call("sysinfo", 99, 179),
    call("exit", 60, 93),
    call("exit_group", 231, 94),
];

/// Opening and reading files. Which ones is for Landlock.
pub const READ: &[Call] = &[
    call("openat", 257, 56),
    call("statx", 332, 291),
    call("newfstatat", 262, 79),
    call("lseek", 8, 62),
    call("pread64", 17, 67),
    call("preadv", 295, 69),
    call("getdents64", 217, 61),
    call("readlinkat", 267, 78),
    x86_only("readlink", 89),
    call("faccessat", 269, 48),
    call("faccessat2", 439, 439),
];

/// Taking connections from a listener that was handed over. Not making one.
pub const ACCEPT: &[Call] = &[
    call("accept4", 288, 242),
    call("getpeername", 52, 205),
    call("getsockname", 51, 204),
    call("setsockopt", 54, 208),
];

/// Changing files, durably.
pub const WRITE: &[Call] = &[
    call("pwrite64", 18, 68),
    call("pwritev", 296, 70),
    call("ftruncate", 77, 46),
    call("fallocate", 285, 47),
    call("fadvise64", 221, 223),
    call("fsync", 74, 82),
    call("fdatasync", 75, 83),
    call("syncfs", 306, 267),
    call("copy_file_range", 326, 285),
    call("sendfile", 40, 71),
    x86_only("rename", 82),
    call("renameat", 264, 38),
    call("renameat2", 316, 276),
    x86_only("unlink", 87),
    call("unlinkat", 263, 35),
    x86_only("rmdir", 84),
    x86_only("mkdir", 83),
    call("mkdirat", 258, 34),
    x86_only("link", 86),
    call("linkat", 265, 37),
    call("fchmod", 91, 52),
    call("fchmodat", 268, 53),
    x86_only("chmod", 90),
    call("umask", 95, 166),
    call("flock", 73, 32),
    call("fstatfs", 138, 44),
    call("statfs", 137, 43),
    call("mlock", 149, 228),
    call("munlock", 150, 229),
];

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;

    use hopmail_core::config::LogFormat;
    use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, TargetArch};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;
    use crate::config::CertFiles;
    use crate::role::{FrontSettings, StoreSettings};
    use crate::tls::Clients;

    fn settings(own: Own) -> Settings {
        Settings {
            log_level: "info".into(),
            log_format: LogFormat::Json,
            verbosity: 0,
            max_message: 1 << 20,
            own,
        }
    }

    fn store(first_start: bool) -> Sandbox {
        Sandbox::new(&settings(Own::Store(StoreSettings {
            volume: "/volume".into(),
            root_key: "/keys/root.key".into(),
            first_start,
        })))
    }

    fn front() -> Sandbox {
        Sandbox::new(&settings(Own::Front(front_settings())))
    }

    fn front_settings() -> FrontSettings {
        FrontSettings {
            hostname: "mail.example.org".into(),
            domains: vec![],
            tls: CertFiles {
                cert: "/tls/cert.pem".into(),
                key: "/tls/key.pem".into(),
            },
            clients: Clients::WithCertificate {
                ca: "/ca/service.pem".into(),
            },
            peers: vec![],
            max_connections: 1,
        }
    }

    fn parse() -> Sandbox {
        Sandbox::new(&settings(Own::Parse))
    }

    fn names(sandbox: &Sandbox) -> BTreeSet<&'static str> {
        let calls = sandbox.calls.iter().flat_map(|g| g.iter());
        calls.map(|c| c.name).collect()
    }

    /// ARC.10.
    #[test]
    fn only_the_store_reaches_the_volume_and_the_root_key() {
        let paths = |s: &Sandbox| [s.read.clone(), s.write.clone()].concat();
        let none: [PathBuf; 0] = [];
        assert_eq!(paths(&parse()), none);
        assert_eq!(front().read, ["/ca", "/tls"].map(PathBuf::from));
        assert_eq!(front().write, none);
        assert_eq!(store(false).write, [PathBuf::from("/volume")]);
        assert_eq!(store(false).read, [PathBuf::from("/keys")]);
        let first = store(true);
        assert_eq!(first.write, ["/volume", "/keys"].map(PathBuf::from));
    }

    /// ARC.13, ARC.14.
    #[test]
    fn no_role_has_a_call_that_reaches_out() {
        for sandbox in [parse(), front(), store(false), store(true)] {
            let names = names(&sandbox);
            for never in [
                "execve",
                "execveat",
                "fork",
                "vfork",
                "socket",
                "connect",
                "bind",
                "listen",
                "ptrace",
                "process_vm_readv",
                "io_uring_setup",
                "bpf",
                "mount",
                "kill",
                "userfaultfd",
            ] {
                assert!(!names.contains(never), "{never}");
            }
        }
        assert!(!names(&parse()).contains("openat"));
        assert!(!names(&front()).contains("unlinkat"));
        assert!(!names(&store(false)).contains("accept4"));
        assert!(parse().memory.is_some());
    }

    #[test]
    fn the_filters_compile_for_both_architectures() {
        for (arch, target) in [
            ("x86_64", TargetArch::x86_64),
            ("aarch64", TargetArch::aarch64),
        ] {
            for sandbox in [parse(), front(), store(false)] {
                let rules = sandbox.rules(arch).unwrap();
                let calls = sandbox.calls.iter().flat_map(|g| g.iter());
                let there = calls.filter(|c| c.number(arch).is_some()).count();
                assert_eq!(rules.len(), there, "a number that's there twice");
                let (no, yes) = (SeccompAction::Errno(1), SeccompAction::Allow);
                let filter = SeccompFilter::new(rules, no, yes, target).unwrap();
                assert!(BpfProgram::try_from(filter).is_ok());
            }
        }
    }

    /// Landlock keeps signals in only since Linux 6.12, so the filter does it alone.
    #[test]
    fn no_role_can_signal_another_process() {
        use seccompiler::{SeccompCmpArgLen::Qword, SeccompCmpOp, SeccompCondition, SeccompRule};
        let only = |arg, is: u64| {
            let masked = SeccompCmpOp::MaskedEq(LOW);
            let condition = SeccompCondition::new(arg, Qword, masked, is).unwrap();
            SeccompRule::new(vec![condition]).unwrap()
        };
        for sandbox in [parse(), front(), store(false), store(true)] {
            let rules = sandbox.rules("x86_64").unwrap();
            assert_eq!(rules[&234], [only(0, std::process::id().into())], "tgkill");
            let owner = [8, 10, 15].map(|set| only(1, set)); // F_SETOWN, F_SETSIG, F_SETOWN_EX
            assert!(!rules[&72].is_empty(), "fcntl");
            assert!(rules[&72].iter().all(|rule| !owner.contains(rule)));
            let names = names(&sandbox);
            for never in [
                "tkill",
                "rt_sigqueueinfo",
                "rt_tgsigqueueinfo",
                "pidfd_send_signal",
            ] {
                assert!(!names.contains(never), "{never}");
            }
        }
    }

    /// certbot's layout: what's configured is a link out of its directory.
    #[test]
    fn a_front_end_reads_a_certificate_through_a_link() {
        let dir = tempfile::tempdir().unwrap();
        let (live, archive) = (dir.path().join("live"), dir.path().join("archive"));
        for made in [&live, &archive] {
            fs::create_dir(made).unwrap();
        }
        let link = |name: &str| {
            fs::write(archive.join(name), b"x").unwrap();
            let link = live.join(name);
            std::os::unix::fs::symlink(Path::new("../archive").join(name), &link).unwrap();
            link
        };
        let mut settings = front_settings();
        settings.tls = CertFiles {
            cert: link("cert.pem"),
            key: link("key.pem"),
        };
        let files = settings.tls.clone();
        let outside = dir.path().join("other");
        fs::write(&outside, b"x").unwrap();
        confined(
            Sandbox::new(&self::settings(Own::Front(settings))),
            move || {
                assert_eq!(fs::read(&files.cert).unwrap(), b"x");
                assert_eq!(fs::read(&files.key).unwrap(), b"x");
                // Renewed.
                assert!(fs::read_dir(&archive).is_ok());
                assert!(fs::read(&outside).is_err());
            },
        );
    }

    /// Both walls hold for a thread, so each test confines one of its own and then lets it end.
    fn confined<T: Send + 'static>(
        sandbox: Sandbox,
        inside: impl FnOnce() -> T + Send + 'static,
    ) -> T {
        let sandbox = Sandbox {
            // It's the process's, and there are other tests in it.
            memory: None,
            ..sandbox
        };
        let thread = std::thread::spawn(move || {
            sandbox.apply().unwrap();
            inside()
        });
        thread.join().unwrap()
    }

    #[test]
    fn a_confined_thread_still_runs_a_runtime() {
        let sum = confined(parse(), || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let (a, b) = crate::channel::stream_pair().unwrap();
                let mut a = crate::channel::stream(a).unwrap();
                let mut b = crate::channel::stream(b).unwrap();
                a.write_all(b"x").await.unwrap();
                assert_eq!(b.read_u8().await.unwrap(), b'x');
                let task = tokio::spawn(async {
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                    vec![1u8; 10 << 20].len()
                });
                task.await.unwrap() + hopmail_model::WriteId::random().to_bytes().len()
            })
        });
        assert_eq!(sum, (10 << 20) + 16);
    }

    #[test]
    fn a_parser_reaches_nothing() {
        let (own, other) = (std::env::current_exe().unwrap(), "/proc/self/maps");
        let errors = confined(parse(), move || {
            [
                fs::read(own).err(),
                fs::read(other).err(),
                std::process::Command::new("/bin/true").spawn().err(),
                std::net::TcpStream::connect("127.0.0.1:1").err(),
                std::net::TcpListener::bind("127.0.0.1:0").err(),
                std::os::unix::net::UnixListener::bind("/tmp/hopmail-never").err(),
                std::net::UdpSocket::bind("127.0.0.1:0").err(),
            ]
            .map(|e| e.map(|e| e.kind()))
        });
        let denied = Some(std::io::ErrorKind::PermissionDenied);
        assert_eq!(errors, [denied; 7]);
    }

    #[test]
    fn the_store_reaches_its_volume_and_reads_its_key() {
        let dir = tempfile::tempdir().unwrap();
        let (volume, keys) = (dir.path().join("volume"), dir.path().join("keys"));
        for made in [&volume, &keys] {
            fs::create_dir(made).unwrap();
        }
        let (key, outside) = (keys.join("root.key"), dir.path().join("other"));
        for written in [&key, &outside] {
            fs::write(written, b"x").unwrap();
        }
        let sandbox = Sandbox::new(&settings(Own::Store(StoreSettings {
            volume: volume.clone(),
            root_key: key.clone(),
            first_start: false,
        })));
        confined(sandbox, move || {
            fs::create_dir(volume.join("a")).unwrap();
            fs::write(volume.join("a/new"), b"y").unwrap();
            let file = fs::File::open(volume.join("a/new")).unwrap();
            file.sync_all().unwrap();
            file.try_lock().unwrap();
            fs::rename(volume.join("a/new"), volume.join("kept")).unwrap();
            assert_eq!(fs::read(volume.join("kept")).unwrap(), b"y");
            assert_eq!(fs::read_dir(&volume).unwrap().count(), 2);
            fs::remove_file(volume.join("kept")).unwrap();
            assert_eq!(fs::read(&key).unwrap(), b"x");
            assert!(fs::write(&key, b"z").is_err(), "but not written");
            assert!(fs::read(&outside).is_err());
            assert!(fs::write(keys.join("new"), b"z").is_err());
        });
    }
}

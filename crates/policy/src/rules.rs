//! Reglas por programa (tabla de decisión de `ARCHITECTURE.md §10.1`). Cada regla mira las
//! palabras de un comando simple; lo que ninguna reconoce es R2 `unknown`.

use ak_domain::RiskClass::{R0, R1, R2, R3};

use crate::RiskReason::{DataDestruction, Iam, ProdChange, ReadOnly, Reversible, Secrets};
use crate::{Classification, simple_commands};

type C = Classification;

/// Programas de solo lectura: ver archivos, procesos, red o texto.
const READ_ONLY: &[&str] = &[
    "ls",
    "cat",
    "head",
    "tail",
    "less",
    "more",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "ag",
    "wc",
    "echo",
    "printf",
    "pwd",
    "which",
    "whoami",
    "id",
    "uname",
    "date",
    "stat",
    "du",
    "df",
    "ps",
    "sort",
    "uniq",
    "cut",
    "tr",
    "jq",
    "yq",
    "awk",
    "diff",
    "cmp",
    "tree",
    "file",
    "true",
    "false",
    "test",
    "[",
    "basename",
    "dirname",
    "realpath",
    "readlink",
    "hostname",
    "uptime",
    "free",
    "sleep",
    "seq",
    "sha256sum",
    "sha1sum",
    "md5sum",
    "base64",
    "column",
    "nl",
    "fold",
    "xxd",
    "hexdump",
    "strings",
    "nproc",
    "lsof",
    "netstat",
    "ss",
    "ping",
    "dig",
    "nslookup",
    "host",
    "cd",
    "export",
    "env",
    "rtk",
];

/// Programas que cambian el workspace de la corrida (versionado o descartable).
const LOCAL_WRITE: &[&str] = &[
    "touch", "mkdir", "cp", "mv", "rmdir", "ln", "chmod", "chown", "tee", "cargo", "rustc",
    "rustup", "npm", "npx", "pnpm", "yarn", "node", "pip", "pip3", "python", "python3", "uv", "go",
    "make", "just", "gcc", "cc", "tar", "unzip", "zip", "gzip", "gunzip", "patch", "wget",
    "prettier", "eslint", "pytest", "ruff", "black",
];

/// Envoltorios que no cambian el riesgo del comando que lanzan.
const WRAPPERS: &[&str] = &[
    "sudo", "time", "nohup", "nice", "command", "exec", "xargs", "stdbuf",
];

pub(crate) fn classify_simple(words: &[String]) -> C {
    let words = strip_wrappers(words);
    let Some(first) = words.first() else {
        return C::unknown("");
    };
    let subject = words.join(" ");
    let program = first.rsplit('/').next().unwrap_or(first).to_owned();
    let args: Vec<&str> = words[1..].iter().map(String::as_str).collect();
    let rule = match program.as_str() {
        "sh" | "bash" | "zsh" | "dash" => return shell_c(&args, &subject),
        "eval" => return nested(&args.join(" "), &subject),
        "git" => git(&args),
        "kubectl" | "oc" => kubectl(&args),
        "aws" => aws(&args),
        "gcloud" => gcloud(&args),
        "gsutil" => gsutil(&args),
        "az" => az(&args),
        "terraform" | "tofu" => terraform(&args),
        "helm" => helm(&args),
        "docker" | "podman" => docker(&args),
        "psql" | "mysql" | "mariadb" | "sqlite3" => sql_client(&args),
        "redis-cli" => redis(&args),
        "curl" => curl(&args),
        "rm" => rm(&args),
        "find" => return find(&args, &subject),
        "sed" => Some(
            if has_flag(&args, &["-i", "--in-place"]) || args.iter().any(|a| a.starts_with("-i")) {
                (R1, Reversible)
            } else {
                (R0, ReadOnly)
            },
        ),
        p if READ_ONLY.contains(&p) => Some((R0, ReadOnly)),
        p if LOCAL_WRITE.contains(&p) => Some((R1, Reversible)),
        _ => None,
    };
    match rule {
        Some((class, reason)) => C::new(class, reason, subject),
        None => C::unknown(subject),
    }
}

fn strip_wrappers(words: &[String]) -> &[String] {
    let mut i = 0;
    while i < words.len() {
        let w = words[i].as_str();
        let is_assignment = w.contains('=') && !w.starts_with('-') && !w.starts_with('=');
        if is_assignment {
            i += 1;
        } else if WRAPPERS.contains(&w) || (w == "env" && i + 1 < words.len()) {
            i += 1;
            // Opciones del envoltorio (`sudo -u x`, `nice -n 5`, `xargs -0`).
            while i < words.len() && words[i].starts_with('-') {
                let takes_value = matches!(words[i].as_str(), "-u" | "-n" | "-g" | "-I" | "-P");
                i += if takes_value { 2 } else { 1 };
            }
        } else if w == "timeout" {
            i += 1;
            while i < words.len() && words[i].starts_with('-') {
                i += 1;
            }
            i += 1; // duración
        } else {
            break;
        }
    }
    &words[i.min(words.len())..]
}

fn nested(src: &str, subject: &str) -> C {
    simple_commands(src)
        .iter()
        .map(|w| classify_simple(w))
        .reduce(C::max)
        .unwrap_or_else(|| C::unknown(subject))
}

fn shell_c(args: &[&str], subject: &str) -> C {
    match args.iter().position(|a| *a == "-c") {
        Some(i) if i + 1 < args.len() => nested(args[i + 1], subject),
        // Un script o un shell interactivo: no se sabe qué corre.
        _ => C::unknown(subject),
    }
}

fn has_flag(args: &[&str], flags: &[&str]) -> bool {
    args.iter().any(|a| {
        flags
            .iter()
            .any(|f| a == f || a.starts_with(&format!("{f}=")))
    })
}

/// Palabras que no son opciones, salteando el valor de las opciones que lo llevan.
fn positionals<'a>(args: &[&'a str], valued: &[&str]) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if a.starts_with('-') {
            i += if valued.contains(&a) { 2 } else { 1 };
        } else {
            out.push(a);
            i += 1;
        }
    }
    out
}

fn starts_with_any(op: &str, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|p| op.starts_with(p))
}

type Rule = Option<(ak_domain::RiskClass, crate::RiskReason)>;

fn git(args: &[&str]) -> Rule {
    let pos = positionals(args, &["-C", "-c", "--git-dir", "--work-tree"]);
    let sub = *pos.first()?;
    let rest = &pos[1..];
    Some(match sub {
        "status" | "log" | "diff" | "show" | "fetch" | "rev-parse" | "blame" | "ls-files"
        | "ls-remote" | "describe" | "shortlog" | "grep" | "reflog" | "cat-file" | "rev-list"
        | "show-ref" | "remote" | "version" | "help" => (R0, ReadOnly),
        "branch" | "tag"
            if rest.is_empty()
                && !args.iter().any(|a| {
                    a.starts_with('-')
                        && !matches!(*a, "-a" | "-r" | "-l" | "--list" | "-v" | "-vv")
                }) =>
        {
            (R0, ReadOnly)
        }
        "push" => git_push(args, rest),
        "add" | "commit" | "checkout" | "switch" | "restore" | "stash" | "reset" | "clean"
        | "merge" | "rebase" | "cherry-pick" | "revert" | "pull" | "clone" | "init" | "am"
        | "apply" | "mv" | "rm" | "tag" | "branch" | "worktree" | "submodule" | "config"
        | "notes" | "gc" | "lfs" => (R1, Reversible),
        _ => return None,
    })
}

fn git_push(args: &[&str], refspecs: &[&str]) -> (ak_domain::RiskClass, crate::RiskReason) {
    let destructive = has_flag(
        args,
        &[
            "--force",
            "-f",
            "--force-with-lease",
            "--force-if-includes",
            "--mirror",
            "--delete",
            "-d",
            "--prune",
        ],
    ) || args
        .iter()
        .any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains('f') && a.len() <= 4)
        || refspecs
            .iter()
            .skip(1)
            .any(|r| r.starts_with('+') || r.starts_with(':'));
    if destructive {
        return (R3, DataDestruction);
    }
    let to_main = refspecs.iter().skip(1).any(|r| {
        let target = r.rsplit(':').next().unwrap_or(r);
        let target = target.trim_start_matches("refs/heads/");
        matches!(target, "main" | "master")
    });
    if to_main {
        (R2, ProdChange)
    } else {
        (R1, Reversible)
    }
}

const KUBECTL_VALUED: &[&str] = &[
    "-n",
    "--namespace",
    "--context",
    "--cluster",
    "--user",
    "--kubeconfig",
    "-o",
    "--output",
    "-l",
    "--selector",
    "-f",
    "--filename",
    "-c",
    "--container",
    "--field-selector",
    "--type",
    "--from-literal",
    "--from-file",
    "--image",
    "--replicas",
    "--clusterrole",
    "--role",
    "--serviceaccount",
    "--verb",
    "--resource",
];

fn kubectl(args: &[&str]) -> Rule {
    let pos = positionals(args, KUBECTL_VALUED);
    let verb = *pos.first()?;
    let kinds: Vec<String> = pos
        .get(1)
        .map(|k| {
            k.split(',')
                .map(|s| s.split('/').next().unwrap_or(s).to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default();
    let any = |names: &[&str]| kinds.iter().any(|k| names.contains(&k.as_str()));
    const SECRETS: &[&str] = &["secret", "secrets"];
    const RBAC: &[&str] = &[
        "clusterrole",
        "clusterroles",
        "clusterrolebinding",
        "clusterrolebindings",
        "role",
        "roles",
        "rolebinding",
        "rolebindings",
        "serviceaccount",
        "serviceaccounts",
        "sa",
        "token",
    ];
    const DATA: &[&str] = &[
        "pvc",
        "persistentvolumeclaim",
        "persistentvolumeclaims",
        "pv",
        "persistentvolume",
        "persistentvolumes",
        "namespace",
        "namespaces",
        "ns",
        "crd",
        "crds",
        "customresourcedefinition",
        "customresourcedefinitions",
    ];
    Some(match verb {
        "get" if any(SECRETS) && has_flag(args, &["-o", "--output"]) => (R3, Secrets),
        "get" | "describe" | "logs" | "top" | "explain" | "api-resources" | "api-versions"
        | "version" | "cluster-info" | "diff" | "events" | "wait" | "auth" => (R0, ReadOnly),
        "rollout" if matches!(pos.get(1), Some(&"status" | &"history")) => (R0, ReadOnly),
        "config" => match pos.get(1) {
            Some(&"view" | &"get-contexts" | &"current-context" | &"get-clusters") => {
                (R0, ReadOnly)
            }
            _ => (R1, Reversible),
        },
        "delete" if any(DATA) => (R3, DataDestruction),
        "delete" if any(SECRETS) => (R3, Secrets),
        "delete" if any(RBAC) => (R3, Iam),
        // Lo que borra un manifiesto no se sabe desde el comando.
        "delete" if kinds.is_empty() => return None,
        "create" if any(SECRETS) => (R3, Secrets),
        "create" if any(RBAC) => (R3, Iam),
        "delete" | "create" | "apply" | "patch" | "replace" | "edit" | "set" | "scale"
        | "rollout" | "annotate" | "label" | "expose" | "autoscale" | "cordon" | "uncordon"
        | "drain" | "taint" | "run" | "exec" | "cp" | "port-forward" | "attach" | "debug" => {
            (R2, ProdChange)
        }
        _ => return None,
    })
}

const AWS_VALUED: &[&str] = &[
    "--region",
    "--profile",
    "--output",
    "--endpoint-url",
    "--query",
    "--color",
    "--cli-read-timeout",
];

/// Servicios de AWS donde borrar es destruir datos.
const AWS_DATA_SERVICES: &[&str] = &[
    "rds",
    "dynamodb",
    "efs",
    "elasticache",
    "redshift",
    "docdb",
    "neptune",
    "backup",
    "glacier",
    "ecr",
    "logs",
    "opensearch",
    "es",
    "kinesis",
    "timestream-write",
    "memorydb",
    "fsx",
    "ebs",
    "s3control",
];

fn aws(args: &[&str]) -> Rule {
    let pos = positionals(args, AWS_VALUED);
    let service = *pos.first()?;
    let op = pos.get(1).copied().unwrap_or("");
    let read = starts_with_any(
        op,
        &[
            "describe-",
            "list-",
            "get-",
            "head-",
            "batch-get-",
            "lookup-",
        ],
    );
    Some(match service {
        "iam" | "identitystore" | "sso-admin" | "organizations" => {
            if read || starts_with_any(op, &["generate-", "simulate-"]) {
                (R0, ReadOnly)
            } else {
                (R3, Iam)
            }
        }
        "sts" => match op {
            o if o.starts_with("get-") || o == "decode-authorization-message" => (R0, ReadOnly),
            _ => (R3, Iam),
        },
        "secretsmanager" => match op {
            "list-secrets" | "describe-secret" | "list-secret-version-ids" => (R0, ReadOnly),
            _ => (R3, Secrets),
        },
        "ssm" if op.starts_with("get-parameter") && has_flag(args, &["--with-decryption"]) => {
            (R3, Secrets)
        }
        "ssm" if starts_with_any(op, &["put-parameter", "delete-parameter"]) => (R3, Secrets),
        "kms" if starts_with_any(op, &["list-", "describe-", "get-key-rotation-status"]) => {
            (R0, ReadOnly)
        }
        "kms" => (R3, Secrets),
        "s3" => match op {
            "ls" => (R0, ReadOnly),
            "rm" | "rb" => (R3, DataDestruction),
            "sync" if has_flag(args, &["--delete"]) => (R3, DataDestruction),
            _ => (R2, ProdChange),
        },
        "s3api" => match op {
            o if starts_with_any(o, &["delete-bucket", "delete-object"]) => (R3, DataDestruction),
            "put-bucket-policy" | "put-bucket-acl" | "put-object-acl" | "delete-bucket-policy" => {
                (R3, Iam)
            }
            _ if read => (R0, ReadOnly),
            _ => (R2, ProdChange),
        },
        "ec2" if matches!(op, "delete-volume" | "delete-snapshot") => (R3, DataDestruction),
        s if AWS_DATA_SERVICES.contains(&s)
            && starts_with_any(op, &["delete-", "drop-", "purge-"]) =>
        {
            (R3, DataDestruction)
        }
        _ if read => (R0, ReadOnly),
        "help" | "--version" => (R0, ReadOnly),
        _ => (R2, ProdChange),
    })
}

const GCLOUD_READ: &[&str] = &[
    "list",
    "describe",
    "get-iam-policy",
    "get",
    "read",
    "get-value",
    "info",
    "version",
];

fn gcloud(args: &[&str]) -> Rule {
    let pos = positionals(
        args,
        &[
            "--project",
            "--format",
            "--region",
            "--zone",
            "--filter",
            "--account",
        ],
    );
    let group = *pos.first()?;
    let has = |w: &str| pos.contains(&w);
    let read = pos.iter().any(|p| GCLOUD_READ.contains(p));
    let mutating_iam = pos.iter().any(|p| {
        matches!(
            *p,
            "add-iam-policy-binding" | "remove-iam-policy-binding" | "set-iam-policy"
        )
    });
    Some(match group {
        _ if mutating_iam => (R3, Iam),
        "iam" => {
            if read {
                (R0, ReadOnly)
            } else {
                (R3, Iam)
            }
        }
        "secrets" if has("access") => (R3, Secrets),
        "secrets" | "kms" => {
            if read {
                (R0, ReadOnly)
            } else {
                (R3, Secrets)
            }
        }
        "sql" | "spanner" | "firestore" | "bigtable" | "filestore" | "redis" | "storage"
        | "alloydb"
            if has("delete") || has("rm") =>
        {
            (R3, DataDestruction)
        }
        "compute" if (has("disks") || has("snapshots")) && has("delete") => (R3, DataDestruction),
        _ if read || has("ls") || has("cat") => (R0, ReadOnly),
        _ => (R2, ProdChange),
    })
}

fn gsutil(args: &[&str]) -> Rule {
    let pos = positionals(args, &["-o", "-p"]);
    let sub = *pos.first()?;
    Some(match sub {
        "ls" | "cat" | "du" | "stat" | "hash" | "version" => (R0, ReadOnly),
        "rm" | "rb" => (R3, DataDestruction),
        "rsync" if args.contains(&"-d") => (R3, DataDestruction),
        "iam" | "acl" | "defacl" if pos.get(1).is_some_and(|v| *v != "get") => (R3, Iam),
        "iam" | "acl" | "defacl" => (R0, ReadOnly),
        _ => (R2, ProdChange),
    })
}

fn az(args: &[&str]) -> Rule {
    let pos = positionals(
        args,
        &[
            "-g",
            "--resource-group",
            "-n",
            "--name",
            "--subscription",
            "-o",
            "--output",
            "--query",
            "--vault-name",
            "--scope",
            "--assignee",
            "--role",
        ],
    );
    let group = *pos.first()?;
    let has = |w: &str| pos.contains(&w);
    let read = pos.iter().any(|p| {
        matches!(
            *p,
            "list" | "show" | "get" | "exists" | "list-deleted" | "version"
        )
    });
    Some(match group {
        "role" | "ad" => {
            if read && !has("reset") {
                (R0, ReadOnly)
            } else {
                (R3, Iam)
            }
        }
        "keyvault" if has("secret") && (has("show") || has("download")) => (R3, Secrets),
        "keyvault" => {
            if read {
                (R0, ReadOnly)
            } else {
                (R3, Secrets)
            }
        }
        "storage" | "sql" | "cosmosdb" | "disk" | "snapshot" | "postgres" | "mysql" | "redis"
        | "backup"
            if has("delete") || has("delete-batch") || has("purge") =>
        {
            (R3, DataDestruction)
        }
        _ if read => (R0, ReadOnly),
        _ => (R2, ProdChange),
    })
}

fn terraform(args: &[&str]) -> Rule {
    let pos = positionals(args, &["-var", "-var-file", "-target", "-out", "-state"]);
    let sub = *pos.first()?;
    Some(match sub {
        "plan" | "show" | "validate" | "fmt" | "init" | "output" | "providers" | "version"
        | "graph" | "console" | "get" => (R0, ReadOnly),
        "state" => match pos.get(1) {
            Some(&"list" | &"show" | &"pull") => (R0, ReadOnly),
            _ => (R2, ProdChange),
        },
        "workspace" => match pos.get(1) {
            Some(&"list" | &"show") => (R0, ReadOnly),
            _ => (R1, Reversible),
        },
        // Sin el plan no se sabe qué destruye: `-destroy` y `destroy` se tratan como R3.
        "apply" if has_flag(args, &["-destroy"]) => (R3, DataDestruction),
        "destroy" => (R3, DataDestruction),
        "apply" | "import" | "taint" | "untaint" | "refresh" => (R2, ProdChange),
        _ => return None,
    })
}

fn helm(args: &[&str]) -> Rule {
    let pos = positionals(
        args,
        &[
            "-n",
            "--namespace",
            "--kube-context",
            "-f",
            "--values",
            "--set",
            "-o",
            "--output",
            "--version",
        ],
    );
    let sub = *pos.first()?;
    Some(match sub {
        "list" | "ls" | "status" | "get" | "history" | "template" | "lint" | "show" | "search"
        | "version" | "env" | "verify" => (R0, ReadOnly),
        "repo" | "plugin" | "dependency" | "package" | "pull" => (R1, Reversible),
        "install" | "upgrade" | "rollback" | "uninstall" | "delete" | "test" => (R2, ProdChange),
        _ => return None,
    })
}

fn docker(args: &[&str]) -> Rule {
    let pos = positionals(
        args,
        &["-f", "--file", "-p", "--project-name", "--context", "-H"],
    );
    let sub = *pos.first()?;
    let next = pos.get(1).copied();
    Some(match sub {
        "ps" | "images" | "logs" | "inspect" | "version" | "info" | "stats" | "top" | "history"
        | "search" => (R0, ReadOnly),
        "volume" if matches!(next, Some("rm" | "prune")) => (R3, DataDestruction),
        "volume" => (R1, Reversible),
        "system" if next == Some("prune") && has_flag(args, &["--volumes"]) => {
            (R3, DataDestruction)
        }
        "compose" if next == Some("down") && has_flag(args, &["-v", "--volumes"]) => {
            (R3, DataDestruction)
        }
        "push" => (R2, ProdChange),
        "build" | "run" | "pull" | "tag" | "rm" | "rmi" | "stop" | "start" | "restart" | "exec"
        | "compose" | "create" | "kill" | "cp" | "network" | "system" | "image" | "container"
        | "buildx" | "login" | "logout" => (R1, Reversible),
        _ => return None,
    })
}

/// Texto SQL de `-c`/`-e`/`--command`/`--execute`, o la última palabra en sqlite3.
fn sql_text(args: &[&str]) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        for flag in ["-c", "-e", "--command", "--execute"] {
            if a == flag {
                return args.get(i + 1).map(|s| (*s).to_owned());
            }
            if let Some(v) = a.strip_prefix(&format!("{flag}=")) {
                return Some(v.to_owned());
            }
        }
        i += 1;
    }
    None
}

fn sql_client(args: &[&str]) -> Rule {
    let sql = sql_text(args)?.to_ascii_uppercase();
    let sql = sql.split_whitespace().collect::<Vec<_>>().join(" ");
    let has = |needle: &str| sql.contains(needle);
    Some(
        if has("DROP ") || has("TRUNCATE") || has("DELETE FROM") || has("DELETE ") {
            (R3, DataDestruction)
        } else if has("GRANT ")
            || has("REVOKE ")
            || has("CREATE USER")
            || has("CREATE ROLE")
            || has("ALTER ROLE")
            || has("ALTER USER")
            || has("PASSWORD")
        {
            (R3, Iam)
        } else if [
            "SELECT", "SHOW", "EXPLAIN", "\\D", "\\L", "DESCRIBE", "WITH",
        ]
        .iter()
        .any(|p| sql.trim_start().starts_with(p))
            && !has("INSERT")
            && !has("UPDATE ")
        {
            (R0, ReadOnly)
        } else {
            (R2, ProdChange)
        },
    )
}

fn redis(args: &[&str]) -> Rule {
    let pos = positionals(args, &["-h", "-p", "-a", "-n", "-u", "--user", "--pass"]);
    let cmd = pos.first()?.to_ascii_uppercase();
    Some(match cmd.as_str() {
        "FLUSHALL" | "FLUSHDB" | "DEL" | "UNLINK" => (R3, DataDestruction),
        "ACL" | "CONFIG" => (R3, Iam),
        "GET" | "MGET" | "KEYS" | "SCAN" | "INFO" | "PING" | "TTL" | "TYPE" | "EXISTS" | "HGET"
        | "HGETALL" | "LRANGE" | "SMEMBERS" | "DBSIZE" => (R0, ReadOnly),
        _ => (R2, ProdChange),
    })
}

fn curl(args: &[&str]) -> Rule {
    let writes = args.windows(2).any(|w| {
        matches!(w[0], "-X" | "--request")
            && matches!(
                w[1].to_ascii_uppercase().as_str(),
                "POST" | "PUT" | "PATCH" | "DELETE"
            )
    }) || has_flag(
        args,
        &[
            "-d",
            "--data",
            "--data-raw",
            "--data-binary",
            "--data-urlencode",
            "-F",
            "--form",
            "-T",
            "--upload-file",
            "--json",
        ],
    );
    Some(if writes {
        (R2, ProdChange)
    } else {
        (R0, ReadOnly)
    })
}

fn rm(args: &[&str]) -> Rule {
    let root = args
        .iter()
        .any(|a| matches!(*a, "/" | "/*" | "~" | "--no-preserve-root"));
    Some(if root {
        (R3, DataDestruction)
    } else {
        (R1, Reversible)
    })
}

fn find(args: &[&str], subject: &str) -> C {
    if args.contains(&"-delete") {
        return C::new(R1, Reversible, subject);
    }
    match args
        .iter()
        .position(|a| matches!(*a, "-exec" | "-execdir" | "-ok" | "-okdir"))
    {
        Some(i) => {
            let inner: Vec<String> = args[i + 1..]
                .iter()
                .take_while(|a| !matches!(**a, ";" | "\\;" | "+"))
                .filter(|a| **a != "{}")
                .map(|a| (*a).to_owned())
                .collect();
            classify_simple(&inner).max(C::new(R0, ReadOnly, subject))
        }
        None => C::new(R0, ReadOnly, subject),
    }
}

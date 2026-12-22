#![cfg(test)]
//! All commands are scripted responses. No accounts or system paths are touched.
use super::ensure;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Error {
    Missing,
    Denied,
    Failed,
}

type Reply = Result<Option<i32>, Error>;
const OK: Reply = Ok(Some(0));
const NONZERO: Reply = Ok(Some(1));
const ABSENT: Reply = Err(Error::Missing);

fn run(script: &[(&str, Reply)]) -> Result<(), Error> {
    let mut expected = script.iter();
    let result = ensure(
        "service",
        "service",
        &Error::Missing,
        Error::Failed,
        |argv| {
            let (cmd, result) = expected.next().expect("unexpected command");
            assert!(
                argv.iter()
                    .map(String::as_str)
                    .eq(cmd.split_ascii_whitespace())
            );
            *result
        },
    );
    assert!(expected.next().is_none());
    result
}

#[test]
fn existing_account_is_untouched_and_id_failures_stop_creation() {
    run(&[("id service", OK)]).unwrap();
    for error in [ABSENT, Ok(None), Ok(Some(2))] {
        assert_eq!(run(&[("id service", error)]), Err(Error::Failed));
    }
    assert_eq!(
        run(&[
            ("id service", NONZERO),
            ("useradd --help", Err(Error::Denied))
        ]),
        Err(Error::Denied)
    );
}

#[test]
fn busybox_uses_an_explicit_group_and_never_creates_a_password_or_home() {
    for group in [OK, NONZERO, ABSENT] {
        run(&[
            ("id service", NONZERO),
            ("useradd --help", ABSENT),
            ("adduser --help", NONZERO),
            ("addgroup -S service", group),
            ("adduser -S -D -H -s /sbin/nologin -G service service", OK),
        ])
        .unwrap();
    }
}

#[test]
fn missing_tools_or_refused_creation_fail_closed() {
    assert_eq!(
        run(&[
            ("id service", NONZERO),
            ("useradd --help", ABSENT),
            ("adduser --help", ABSENT),
        ]),
        Err(Error::Failed)
    );
    assert_eq!(
        run(&[
            ("id service", NONZERO),
            ("useradd --help", ABSENT),
            ("adduser --help", OK),
            ("addgroup -S service", NONZERO),
            (
                "adduser -S -D -H -s /sbin/nologin -G service service",
                NONZERO
            ),
        ]),
        Err(Error::Failed)
    );
    assert_eq!(
        run(&[
            ("id service", NONZERO),
            ("useradd --help", OK),
            ("groupadd -r service", OK),
            (
                "useradd --system --no-create-home --shell /usr/sbin/nologin -g service service",
                NONZERO
            ),
            ("useradd -r -M -s /sbin/nologin -g service service", NONZERO),
        ]),
        Err(Error::Failed)
    );
}

#[test]
fn shadow_explicit_group_or_automatic_private_group() {
    run(&[
        ("id service", NONZERO),
        ("useradd --help", OK),
        ("groupadd -r service", Ok(Some(9))),
        (
            "useradd --system --no-create-home --shell /usr/sbin/nologin -g service service",
            OK,
        ),
    ])
    .unwrap();
    run(&[
        ("id service", NONZERO),
        ("useradd --help", OK),
        ("groupadd -r service", ABSENT),
        (
            "useradd --system --no-create-home --shell /usr/sbin/nologin -U service",
            NONZERO,
        ),
        ("useradd -r -M -s /sbin/nologin -U service", OK),
    ])
    .unwrap();
}

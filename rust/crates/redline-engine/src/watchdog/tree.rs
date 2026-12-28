//! The supervised process and everything it started, read from `/proc`.
//!
//! A process is remembered by pid and start time, so a reused pid is never
//! signalled. Descendants are collected while their parents are still alive,
//! which also covers those that leave the process group.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use nix::sys::signal::{Signal, kill, killpg};
use nix::unistd::{Pid, getpgrp};

const POLL: Duration = Duration::from_millis(10);
/// A full scan of `/proc` costs milliseconds on a busy host, so the stop loop
/// repeats it less often than it looks at the known processes.
const RESCAN: Duration = Duration::from_millis(100);
/// Time after the deadline to see processes disappear after SIGKILL.
const CONFIRM: Duration = Duration::from_millis(200);

#[derive(Clone, Copy)]
struct Stat {
    state: char,
    parent: i32,
    group: i32,
    started: u64,
}

impl Stat {
    fn running(self) -> bool {
        !matches!(self.state, 'Z' | 'X' | 'x')
    }
}

fn read_stat(pid: i32) -> Option<Stat> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The command name is in parentheses and may contain anything.
    let fields: Vec<&str> = text.rsplit_once(')')?.1.split_whitespace().collect();
    Some(Stat {
        state: fields.first()?.chars().next()?,
        parent: fields.get(1)?.parse().ok()?,
        group: fields.get(2)?.parse().ok()?,
        started: fields.get(19)?.parse().ok()?,
    })
}

fn scan() -> BTreeMap<i32, Stat> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return BTreeMap::new();
    };
    entries
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<i32>().ok())
        .filter_map(|pid| Some((pid, read_stat(pid)?)))
        .collect()
}

/// Whether `pid` still executes. A zombie does not.
#[cfg(test)]
pub(super) fn is_running(pid: u32) -> bool {
    i32::try_from(pid)
        .ok()
        .and_then(read_stat)
        .is_some_and(Stat::running)
}

pub(super) struct ProcessTree {
    root: Option<(i32, u64)>,
    /// Set when the root leads its own group, which is never the watchdog's.
    group: Option<i32>,
    known: BTreeSet<(i32, u64)>,
}

impl ProcessTree {
    pub(super) fn new(root: u32) -> Self {
        let pid = i32::try_from(root).ok().filter(|pid| *pid > 1);
        let stat = pid.and_then(|pid| Some((pid, read_stat(pid)?)));
        let root = stat.map(|(pid, stat)| (pid, stat.started));
        let group = stat
            .filter(|(pid, stat)| stat.group == *pid && stat.group != getpgrp().as_raw())
            .map(|(pid, _)| pid);
        let mut tree = Self {
            root,
            group,
            known: root.into_iter().collect(),
        };
        tree.refresh();
        tree
    }

    pub(super) fn root_alive(&self) -> bool {
        self.root.is_some_and(alive)
    }

    /// Adds new members of the group and new descendants of known processes.
    pub(super) fn refresh(&mut self) {
        let table = scan();
        let own = i32::try_from(std::process::id()).unwrap_or(i32::MAX);
        loop {
            let parents: BTreeSet<i32> = self
                .known
                .iter()
                .filter(|(pid, started)| {
                    table.get(pid).is_some_and(|stat| stat.started == *started)
                })
                .map(|(pid, _)| *pid)
                .collect();
            let found: Vec<(i32, u64)> = table
                .iter()
                .filter(|(pid, stat)| {
                    **pid > 1
                        && **pid != own
                        && (parents.contains(&stat.parent) || self.group == Some(stat.group))
                })
                .map(|(pid, stat)| (*pid, stat.started))
                .filter(|member| !self.known.contains(member))
                .collect();
            if found.is_empty() {
                return;
            }
            self.known.extend(found);
        }
    }

    fn survivors(&self) -> Vec<i32> {
        self.known
            .iter()
            .filter(|member| alive(**member))
            .map(|(pid, _)| *pid)
            .collect()
    }

    fn signal(&self, survivors: &[i32], signal: Signal) {
        // The group first: it also reaches a fork that no scan has seen yet. A
        // group without members is gone, so its id cannot belong to a stranger
        // while a survivor still holds it.
        if let Some(group) = self.group
            && survivors
                .iter()
                .any(|pid| read_stat(*pid).is_some_and(|stat| stat.group == group))
        {
            let _ = killpg(Pid::from_raw(group), signal);
        }
        for pid in survivors {
            let _ = kill(Pid::from_raw(*pid), signal);
        }
    }

    /// SIGTERM, then SIGKILL after a grace period, all within `deadline`.
    /// Returns whether every process was seen dead.
    pub(super) fn stop(&mut self, deadline: Duration) -> bool {
        let start = Instant::now();
        let grace = start + deadline * 3 / 5;
        let limit = start + deadline + CONFIRM;
        self.refresh();
        let mut scanned = Instant::now();
        self.signal(&self.survivors(), Signal::SIGTERM);
        let mut killing = false;
        loop {
            let now = Instant::now();
            // Never report success, or start killing, from an old list.
            let due = now.duration_since(scanned) >= RESCAN
                || (now >= grace && !killing)
                || self.survivors().is_empty();
            if due {
                self.refresh();
                scanned = Instant::now();
            }
            let survivors = self.survivors();
            if survivors.is_empty() {
                return true;
            }
            if now >= limit {
                return false;
            }
            if now >= grace {
                killing = true;
                self.signal(&survivors, Signal::SIGKILL);
            }
            std::thread::sleep(POLL);
        }
    }
}

fn alive((pid, started): (i32, u64)) -> bool {
    read_stat(pid).is_some_and(|stat| stat.started == started && stat.running())
}

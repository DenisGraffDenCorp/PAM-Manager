use crate::model::UserInfo;
use crate::paths::SystemRoot;
use crate::{ReadError, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;

pub const FALLBACK_UID_MIN: u32 = 1000;

pub fn read_users(root: &SystemRoot) -> Result<(u32, Vec<UserInfo>)> {
    let passwd_path = root.passwd();
    let group_path = root.group();
    let passwd = fs::read_to_string(&passwd_path).map_err(|e| ReadError::new(&passwd_path, e))?;
    let group = fs::read_to_string(&group_path).map_err(|e| ReadError::new(&group_path, e))?;
    let groups = parse_groups(&group);
    let uid_min = read_uid_min(root);

    let mut users = passwd
        .lines()
        .filter_map(parse_passwd_line)
        .map(|mut user| {
            user.groups = groups_for_user(&groups, &user.username, user.primary_gid);
            user.primary_group = groups
                .iter()
                .find(|(_, group)| group.gid == user.primary_gid)
                .map(|(name, _)| name.clone());
            user.interactive = user.uid >= uid_min && is_login_shell(&user.shell);
            user
        })
        .collect::<Vec<_>>();
    users.sort_by(|a, b| a.username.cmp(&b.username));
    Ok((uid_min, users))
}

pub fn interactive_users(users: &[UserInfo]) -> Vec<UserInfo> {
    users
        .iter()
        .filter(|user| user.interactive)
        .cloned()
        .collect()
}

fn read_uid_min(root: &SystemRoot) -> u32 {
    let Ok(contents) = fs::read_to_string(root.login_defs()) else {
        return FALLBACK_UID_MIN;
    };
    contents
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .find_map(|line| {
            let mut fields = line.split_whitespace();
            (fields.next()? == "UID_MIN")
                .then(|| fields.next()?.parse().ok())
                .flatten()
        })
        .unwrap_or(FALLBACK_UID_MIN)
}

fn parse_passwd_line(line: &str) -> Option<UserInfo> {
    let fields = line.split(':').collect::<Vec<_>>();
    if fields.len() < 7 {
        return None;
    }
    Some(UserInfo {
        username: fields[0].to_owned(),
        uid: fields[2].parse().ok()?,
        primary_gid: fields[3].parse().ok()?,
        primary_group: None,
        home: fields[5].to_owned(),
        shell: fields[6].to_owned(),
        groups: Vec::new(),
        interactive: false,
    })
}

fn is_login_shell(shell: &str) -> bool {
    let name = shell.rsplit('/').next().unwrap_or(shell);
    !matches!(name, "nologin" | "false" | "sync" | "shutdown" | "halt")
}

#[derive(Debug)]
struct Group {
    gid: u32,
    members: Vec<String>,
}

fn parse_groups(contents: &str) -> BTreeMap<String, Group> {
    contents
        .lines()
        .filter_map(|line| {
            let fields = line.split(':').collect::<Vec<_>>();
            if fields.len() < 4 {
                return None;
            }
            let gid = fields[2].parse().ok()?;
            let members = fields[3]
                .split(',')
                .filter(|member| !member.is_empty())
                .map(str::to_owned)
                .collect();
            Some((fields[0].to_owned(), Group { gid, members }))
        })
        .collect()
}

fn groups_for_user(groups: &BTreeMap<String, Group>, username: &str, gid: u32) -> Vec<String> {
    groups
        .iter()
        .filter(|(_, group)| group.gid == gid || group.members.iter().any(|m| m == username))
        .map(|(name, _)| name.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

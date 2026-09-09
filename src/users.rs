use crate::paths::SystemRoot;
use crate::{ReadError, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct User {
    pub username: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
    pub groups: Vec<String>,
}

pub fn read_regular_users(root: &SystemRoot) -> Result<Vec<User>> {
    let passwd_path = root.passwd();
    let group_path = root.group();
    let passwd = fs::read_to_string(&passwd_path).map_err(|e| ReadError::new(&passwd_path, e))?;
    let group = fs::read_to_string(&group_path).map_err(|e| ReadError::new(&group_path, e))?;
    let groups = parse_groups(&group);

    let mut users = passwd
        .lines()
        .filter_map(parse_passwd_line)
        .filter(|user| user.uid >= 1000 && is_login_shell(&user.shell))
        .map(|mut user| {
            user.groups = groups_for_user(&groups, &user.username, user.gid);
            user
        })
        .collect::<Vec<_>>();
    users.sort_by(|a, b| a.username.cmp(&b.username));
    Ok(users)
}

fn parse_passwd_line(line: &str) -> Option<User> {
    let fields = line.split(':').collect::<Vec<_>>();
    if fields.len() < 7 {
        return None;
    }
    Some(User {
        username: fields[0].to_owned(),
        uid: fields[2].parse().ok()?,
        gid: fields[3].parse().ok()?,
        home: fields[5].to_owned(),
        shell: fields[6].to_owned(),
        groups: Vec::new(),
    })
}

fn is_login_shell(shell: &str) -> bool {
    let name = shell.rsplit('/').next().unwrap_or(shell);
    !matches!(name, "nologin" | "false")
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

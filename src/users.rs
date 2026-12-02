use crate::model::{RangeSource, UidRanges, UserCategory, UserInfo};
use crate::paths::SystemRoot;
use crate::{ReadError, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;

const FALLBACK_UID_MIN: u32 = 1000;
const FALLBACK_UID_MAX: u32 = 60000;
const FALLBACK_SYS_UID_MIN: u32 = 101;

pub fn read_users(root: &SystemRoot) -> Result<(UidRanges, Vec<UserInfo>)> {
    let passwd_path = root.passwd();
    let group_path = root.group();
    let passwd =
        fs::read_to_string(&passwd_path).map_err(|error| ReadError::new(&passwd_path, error))?;
    let group =
        fs::read_to_string(&group_path).map_err(|error| ReadError::new(&group_path, error))?;
    let groups = parse_groups(&group);
    let ranges = read_uid_ranges(root);
    let listed_shells = read_listed_shells(root);

    let mut users = passwd
        .lines()
        .filter_map(parse_passwd_line)
        .map(|mut user| {
            (user.groups, user.supplementary_groups) =
                groups_for_user(&groups, &user.username, user.primary_gid);
            user.primary_group = groups
                .iter()
                .find(|(_, group)| group.gid == user.primary_gid)
                .map(|(name, _)| name.clone());
            user.category = classify_uid(user.uid, &ranges);
            user.shell_listed = listed_shells
                .as_ref()
                .map(|shells| shells.contains(user.shell.as_str()));
            user
        })
        .collect::<Vec<_>>();
    users.sort_by(|a, b| a.uid.cmp(&b.uid).then_with(|| a.username.cmp(&b.username)));
    Ok((ranges, users))
}

fn read_uid_ranges(root: &SystemRoot) -> UidRanges {
    let Ok(contents) = fs::read_to_string(root.login_defs()) else {
        return fallback_ranges();
    };
    let values = contents
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            Some((
                fields.next()?.to_owned(),
                fields.next()?.parse::<u32>().ok()?,
            ))
        })
        .collect::<BTreeMap<_, _>>();
    let regular_min = values.get("UID_MIN").copied().unwrap_or(FALLBACK_UID_MIN);
    let regular_max = values.get("UID_MAX").copied().unwrap_or(FALLBACK_UID_MAX);
    UidRanges {
        regular_min,
        regular_max,
        system_min: values
            .get("SYS_UID_MIN")
            .copied()
            .unwrap_or(FALLBACK_SYS_UID_MIN),
        system_max: values
            .get("SYS_UID_MAX")
            .copied()
            .unwrap_or_else(|| regular_min.saturating_sub(1)),
        source: RangeSource::LoginDefs,
    }
}

fn fallback_ranges() -> UidRanges {
    UidRanges {
        regular_min: FALLBACK_UID_MIN,
        regular_max: FALLBACK_UID_MAX,
        system_min: FALLBACK_SYS_UID_MIN,
        system_max: FALLBACK_UID_MIN - 1,
        source: RangeSource::FallbackDefaults,
    }
}

fn read_listed_shells(root: &SystemRoot) -> Option<BTreeSet<String>> {
    fs::read_to_string(root.shells()).ok().map(|contents| {
        contents
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(str::to_owned)
            .collect()
    })
}

fn classify_uid(uid: u32, ranges: &UidRanges) -> UserCategory {
    if uid == 0 {
        UserCategory::Root
    } else if (ranges.regular_min..=ranges.regular_max).contains(&uid) {
        UserCategory::RegularUidRange
    } else if (ranges.system_min..=ranges.system_max).contains(&uid) {
        UserCategory::SystemUidRange
    } else {
        UserCategory::OutsideConfiguredRanges
    }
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
        supplementary_groups: Vec::new(),
        category: UserCategory::OutsideConfiguredRanges,
        shell_listed: None,
    })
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

fn groups_for_user(
    groups: &BTreeMap<String, Group>,
    username: &str,
    gid: u32,
) -> (Vec<String>, Vec<String>) {
    let mut all = Vec::new();
    let mut supplementary = Vec::new();
    for (name, group) in groups {
        if group.gid == gid {
            all.push(name.clone());
        } else if group.members.iter().any(|member| member == username) {
            all.push(name.clone());
            supplementary.push(name.clone());
        }
    }
    (all, supplementary)
}

#[cfg(test)]
mod tests {
    use super::classify_uid;
    use crate::model::{RangeSource, UidRanges, UserCategory};

    #[test]
    fn categories_describe_configured_ranges_not_runtime_behavior() {
        let ranges = UidRanges {
            regular_min: 1000,
            regular_max: 60000,
            system_min: 101,
            system_max: 999,
            source: RangeSource::LoginDefs,
        };
        assert_eq!(classify_uid(0, &ranges), UserCategory::Root);
        assert_eq!(classify_uid(999, &ranges), UserCategory::SystemUidRange);
        assert_eq!(classify_uid(1000, &ranges), UserCategory::RegularUidRange);
        assert_eq!(
            classify_uid(70000, &ranges),
            UserCategory::OutsideConfiguredRanges
        );
    }
}

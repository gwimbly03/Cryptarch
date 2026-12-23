//! Folders shared by an organization, which Bitwarden calls collections.
//!
//! Changes here reach other people. Saving a folder sends the whole list of who
//! can use it, and the server puts that list in place of the old one. So the list
//! is always read first and sent back as it was, and when it can't be read in
//! full, nothing is changed.

use crate::{api::{Api, ApiError}, model::{get, list, text}};
use reqwest::Method;
use serde_json::{json, Value};

const REFUSED: &str = "You don't have permission for that, or the folder is gone.";

/// An organization new shared folders can be made in.
#[derive(Clone, Debug, PartialEq)]
pub struct Org {
    pub id: String,
    pub name: String,
}

fn yes(v: &Value, key: &str) -> bool {
    get(v, key).as_bool().unwrap_or(false)
}
/// Whether the user is an owner or administrator there.
fn runs(org: &Value) -> bool {
    get(org, "type").as_u64().is_some_and(|t| t <= 1)
}
fn may(org: &Value, permission: &str) -> bool {
    yes(get(org, "permissions"), permission)
}
fn active(org: &Value) -> bool {
    get(org, "enabled").as_bool().unwrap_or(true)
}

/// Whether the user may (rename, delete) a shared folder. The server decides in
/// the end; this keeps choices that would be refused out of the menus.
pub fn rights(org: &Value, folder: &Value) -> (bool, bool) {
    // Everyone's own space in the organization stays as it is.
    if !active(org) || get(folder, "type").as_u64() == Some(1) || text(folder, "defaultUserCollectionEmail").is_some() {
        return (false, false);
    }
    let all = runs(org) && get(org, "allowAdminAccessToAllCollectionItems").as_bool().unwrap_or(true);
    let own = yes(folder, "manage");
    (own || all || may(org, "editAnyCollection"),
        all || may(org, "deleteAnyCollection") || (own && (runs(org) || !yes(org, "limitCollectionDeletion"))))
}

pub fn can_add(org: &Value) -> bool {
    active(org) && (runs(org) || may(org, "createNewCollections") || !yes(org, "limitCollectionCreation"))
}

/// Who can use a folder, exactly as the server wants it back. None if any of it
/// is missing: sending back half a list would take access away from the rest.
fn access(details: &Value) -> Option<(Vec<Value>, Vec<Value>)> {
    let all = |key: &str| get(details, key).as_array()?.iter().map(|a| {
        let flag = |k: &str| get(a, k).as_bool();
        Some(json!({ "id": text(a, "id")?, "readOnly": flag("readOnly")?, "hidePasswords": flag("hidePasswords")?, "manage": flag("manage")? }))
    }).collect::<Option<Vec<_>>>();
    Some((all("groups")?, all("users")?))
}

fn why(e: ApiError) -> String {
    match e {
        ApiError::NotFound => REFUSED.into(),
        e => e.to_string(),
    }
}

async fn read(api: &Api, org: &str, id: &str) -> Result<(Value, Vec<Value>, Vec<Value>), String> {
    let v = api.call(Method::GET, &format!("/organizations/{org}/collections/{id}/details"), None).await.map_err(why)?;
    if text(&v, "id") != Some(id) {
        return Err("The server's answer about this folder makes no sense.".into());
    }
    let (groups, users) = access(&v).ok_or("The server didn't say who can use this folder, and saving it could shut them out.")?;
    Ok((v, groups, users))
}

/// Make a folder that only `me` can use, or everyone who can use the folder `like`.
pub async fn add(api: &Api, org: &str, me: &str, name: String, like: Option<String>) -> Result<Value, String> {
    let (groups, mut users) = match like {
        Some(id) => read(api, org, &id).await.map(|(_, g, u)| (g, u))?,
        None => (vec![], vec![]),
    };
    // Someone has to be able to manage it.
    users.retain(|u| u["id"] != me);
    users.push(json!({ "id": me, "readOnly": false, "hidePasswords": false, "manage": true }));
    let req = json!({ "name": name, "externalId": null, "groups": groups, "users": users });
    let mut v = api.call(Method::POST, &format!("/organizations/{org}/collections"), Some(&req)).await.map_err(why)?;
    // Some servers leave the user's own rights out of this answer.
    for (k, to) in [("organizationId", json!(org)), ("readOnly", json!(false)), ("manage", json!(true))] {
        crate::model::put(&mut v, k, to);
    }
    Ok(v)
}

/// Give folders new (encrypted) names. Returns those changed, and what went wrong.
pub async fn rename(api: &Api, org: &str, names: Vec<(String, String)>) -> (Vec<(String, String)>, Result<(), String>) {
    // Read everything before changing anything.
    let mut ready = vec![];
    for (id, name) in names {
        match read(api, org, &id).await {
            Ok((old, groups, users)) => ready.push((id, name.clone(), json!({
                "name": name, "externalId": get(&old, "externalId"), "groups": groups, "users": users,
            }))),
            Err(e) => return (vec![], Err(e)),
        }
    }
    let mut done = vec![];
    for (id, name, req) in ready {
        match api.call(Method::PUT, &format!("/organizations/{org}/collections/{id}"), Some(&req)).await {
            Ok(_) => done.push((id, name)),
            Err(e) => {
                let some = if done.is_empty() { "" } else { " Some folders inside it were already renamed." };
                return (done, Err(format!("{}{some}", why(e))));
            }
        }
    }
    (done, Ok(()))
}

pub async fn delete(api: &Api, org: &str, id: &str) -> Result<(), String> {
    api.call(Method::DELETE, &format!("/organizations/{org}/collections/{id}"), None).await.map(|_| ()).map_err(why)
}

/// Put an item in exactly these shared folders. None: the user can't see it anymore.
pub async fn place(api: &Api, item: &str, folders: &[String]) -> Result<Option<Value>, String> {
    let v = api.call(Method::PUT, &format!("/ciphers/{item}/collections_v2"), Some(&json!({ "collectionIds": folders }))).await.map_err(why)?;
    let mut c = get(&v, "cipher").clone();
    if yes(&v, "unavailable") || !c.is_object() {
        return Ok(None);
    }
    if crate::model::collection_ids(&c).is_none() {
        c["collectionIds"] = json!(folders);
    }
    Ok(Some(c))
}

/// The user's place in the organization, by which it knows its members.
pub fn member<'a>(profile: &'a Value, org: &str) -> Option<&'a str> {
    find(profile, org).and_then(|o| text(o, "organizationUserId"))
}
pub fn find<'a>(profile: &'a Value, org: &str) -> Option<&'a Value> {
    list(profile, "organizations").iter().find(|o| text(o, "id") == Some(org))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn half_an_access_list_is_no_access_list() {
        let one = |id: &str| json!({"id": id, "readOnly": true, "hidePasswords": false, "manage": false});
        let (g, u) = access(&json!({"groups": [one("g")], "users": [one("a"), one("b")]})).unwrap();
        assert_eq!((g, u), (vec![one("g")], vec![one("a"), one("b")]));
        assert!(access(&json!({"Groups": [], "Users": []})).is_some());
        for bad in [json!({}), json!({"groups": null, "users": []}), json!({"groups": [], "users": null}), json!({"groups": []}),
            json!({"groups": [], "users": [{"id": "a", "readOnly": true, "hidePasswords": false}]}), json!({"groups": [], "users": [{"manage": true}]})] {
            assert!(access(&bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn menus_follow_the_organizations_rules() {
        let (mine, theirs) = (json!({"manage": true}), json!({"manage": false}));
        let member = json!({"type": 2});
        assert_eq!((rights(&member, &mine), rights(&member, &theirs)), ((true, true), (false, false)));
        assert_eq!(rights(&json!({"type": 2, "limitCollectionDeletion": true}), &mine), (true, false));
        assert_eq!(rights(&json!({"type": 0, "allowAdminAccessToAllCollectionItems": true}), &theirs), (true, true));
        assert_eq!(rights(&json!({"type": 1, "allowAdminAccessToAllCollectionItems": false}), &theirs), (false, false));
        assert_eq!(rights(&json!({"type": 4, "permissions": {"editAnyCollection": true}}), &theirs), (true, false));
        assert_eq!(rights(&json!({"type": 0, "enabled": false}), &mine), (false, false));
        assert_eq!(rights(&json!({"type": 0}), &json!({"manage": true, "type": 1})), (false, false));
        assert!(can_add(&member) && can_add(&json!({"type": 0, "limitCollectionCreation": true})));
        assert!(!can_add(&json!({"type": 2, "limitCollectionCreation": true})));
        assert!(can_add(&json!({"type": 4, "limitCollectionCreation": true, "permissions": {"createNewCollections": true}})));
    }
}

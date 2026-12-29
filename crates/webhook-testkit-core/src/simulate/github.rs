//! GitHub deliveries for one pull request. Every object has the fields that GitHub's `OpenAPI`
//! document of webhook payloads requires.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::{Ids, Spec, compact, headers, spec};
use crate::time::iso8601;

const API: &str = "https://api.github.com";
const WEB: &str = "https://github.com";
const REPO: &str = "acme/webhook-app";
const BRANCH: &str = "fix/idempotent-webhooks";
const TITLE: &str = "Handle duplicate deliveries";
const AUTHOR: (&str, u64) = ("octocat", 583_231);
const REVIEWER: (&str, u64) = ("hubot", 480_938);

fn account((login, id): (&str, u64), kind: &str) -> Value {
    let api = format!("{API}/users/{login}");
    json!({
        "login": login, "id": id, "node_id": format!("U_kgDO{id:08}"),
        "avatar_url": format!("https://avatars.githubusercontent.com/u/{id}?v=4"),
        "gravatar_id": "", "url": api, "html_url": format!("{WEB}/{login}"),
        "followers_url": format!("{api}/followers"),
        "following_url": format!("{api}/following{{/other_user}}"),
        "gists_url": format!("{api}/gists{{/gist_id}}"),
        "starred_url": format!("{api}/starred{{/owner}}{{/repo}}"),
        "subscriptions_url": format!("{api}/subscriptions"),
        "organizations_url": format!("{api}/orgs"), "repos_url": format!("{api}/repos"),
        "events_url": format!("{api}/events{{/privacy}}"),
        "received_events_url": format!("{api}/received_events"), "type": kind,
        "user_view_type": "public", "site_admin": false,
    })
}

struct Chain {
    hook: u64,
    repo: u64,
    pull: u64,
    number: u64,
    node: String,
    review: u64,
    base: String,
    /// The pull request's commit when it was opened, and after the push to it.
    heads: [String; 2],
    merge: String,
    trees: [String; 2],
    start: i64,
}

impl Chain {
    fn new(ids: &mut Ids, start: i64) -> Self {
        Self {
            hook: 500_000_000 + ids.next() % 100_000_000,
            repo: 800_000_000 + ids.next() % 100_000_000,
            pull: 2_000_000_000 + ids.next() % 900_000_000,
            number: 1 + ids.next() % 400,
            node: ids.base62(11),
            review: 2_400_000_000 + ids.next() % 100_000_000,
            base: ids.hex(40),
            heads: [ids.hex(40), ids.hex(40)],
            merge: ids.hex(40),
            trees: [ids.hex(40), ids.hex(40)],
            start,
        }
    }

    fn repository(&self) -> Value {
        // Some of these are templates for a client to fill in.
        const URLS: [(&str, &str); 37] = [
            ("forks_url", "/forks"),
            ("keys_url", "/keys{/key_id}"),
            ("collaborators_url", "/collaborators{/collaborator}"),
            ("teams_url", "/teams"),
            ("hooks_url", "/hooks"),
            ("issue_events_url", "/issues/events{/number}"),
            ("events_url", "/events"),
            ("assignees_url", "/assignees{/user}"),
            ("branches_url", "/branches{/branch}"),
            ("tags_url", "/tags"),
            ("blobs_url", "/git/blobs{/sha}"),
            ("git_tags_url", "/git/tags{/sha}"),
            ("git_refs_url", "/git/refs{/sha}"),
            ("trees_url", "/git/trees{/sha}"),
            ("statuses_url", "/statuses/{sha}"),
            ("languages_url", "/languages"),
            ("stargazers_url", "/stargazers"),
            ("contributors_url", "/contributors"),
            ("subscribers_url", "/subscribers"),
            ("subscription_url", "/subscription"),
            ("commits_url", "/commits{/sha}"),
            ("git_commits_url", "/git/commits{/sha}"),
            ("comments_url", "/comments{/number}"),
            ("issue_comment_url", "/issues/comments{/number}"),
            ("contents_url", "/contents/{+path}"),
            ("compare_url", "/compare/{base}...{head}"),
            ("merges_url", "/merges"),
            ("archive_url", "/{archive_format}{/ref}"),
            ("downloads_url", "/downloads"),
            ("issues_url", "/issues{/number}"),
            ("pulls_url", "/pulls{/number}"),
            ("milestones_url", "/milestones{/number}"),
            (
                "notifications_url",
                "/notifications{?since,all,participating}",
            ),
            ("labels_url", "/labels{/name}"),
            ("releases_url", "/releases{/id}"),
            ("deployments_url", "/deployments"),
            ("url", ""),
        ];
        let created = iso8601(self.start - 300 * 86_400);
        let mut repo = json!({
            "id": self.repo, "node_id": format!("R_kgDO{}", &self.node[..6]), "name": "webhook-app",
            "full_name": REPO, "private": true, "owner": account(("acme", 9_919_191), "Organization"),
            "html_url": format!("{WEB}/{REPO}"), "description": null, "fork": false,
        });
        for (name, path) in URLS {
            repo[name] = json!(format!("{API}/repos/{REPO}{path}"));
        }
        let rest = json!({
            "created_at": created, "updated_at": created, "pushed_at": iso8601(self.start),
            "git_url": format!("git://github.com/{REPO}.git"),
            "ssh_url": format!("git@github.com:{REPO}.git"),
            "clone_url": format!("{WEB}/{REPO}.git"), "svn_url": format!("{WEB}/{REPO}"),
            "homepage": null, "size": 412, "stargazers_count": 0, "watchers_count": 0,
            "language": "TypeScript", "has_issues": true, "has_projects": true,
            "has_downloads": true, "has_wiki": false, "has_pages": false, "has_discussions": false,
            "forks_count": 0, "mirror_url": null, "archived": false, "disabled": false,
            "open_issues_count": 1, "license": null, "allow_forking": false, "is_template": false,
            "web_commit_signoff_required": false, "topics": [], "visibility": "private", "forks": 0,
            "open_issues": 1, "watchers": 0, "default_branch": "main",
        });
        for (name, value) in rest.as_object().into_iter().flatten() {
            repo[name.as_str()] = value.clone();
        }
        repo
    }

    /// The pull request as it is in every event about it.
    fn pull_request(&self, head: &str, step: i64, merged: bool) -> Value {
        let api = format!("{API}/repos/{REPO}/pulls/{}", self.number);
        let issue = format!("{API}/repos/{REPO}/issues/{}", self.number);
        let web = format!("{WEB}/{REPO}/pull/{}", self.number);
        let statuses = format!("{API}/repos/{REPO}/statuses/{head}");
        let now = iso8601(self.start + step);
        let owner = || account(("acme", 9_919_191), "Organization");
        let side = |name: &str, sha: &str| {
            json!({
                "label": format!("acme:{name}"), "ref": name, "sha": sha, "user": owner(),
                "repo": self.repository(),
            })
        };
        json!({
            "url": api, "id": self.pull, "node_id": format!("PR_kwDO{}", self.node),
            "html_url": web, "diff_url": format!("{web}.diff"), "patch_url": format!("{web}.patch"),
            "issue_url": issue, "number": self.number,
            "state": if merged { "closed" } else { "open" }, "locked": false, "title": TITLE,
            "user": account(AUTHOR, "User"),
            "body": "Providers deliver at least once, so the handler must not repeat its work.",
            "created_at": iso8601(self.start), "updated_at": now,
            "closed_at": merged.then_some(&now), "merged_at": merged.then_some(&now),
            "merge_commit_sha": merged.then_some(&self.merge), "assignee": null, "assignees": [],
            "requested_reviewers": [], "requested_teams": [], "labels": [], "milestone": null,
            "draft": false, "commits_url": format!("{api}/commits"),
            "review_comments_url": format!("{api}/comments"),
            "review_comment_url": format!("{API}/repos/{REPO}/pulls/comments{{/number}}"),
            "comments_url": format!("{issue}/comments"), "statuses_url": statuses,
            "head": side(BRANCH, head), "base": side("main", &self.base),
            "_links": {
                "self": { "href": api }, "html": { "href": web }, "issue": { "href": issue },
                "comments": { "href": format!("{issue}/comments") },
                "review_comments": { "href": format!("{api}/comments") },
                "review_comment": { "href": format!("{API}/repos/{REPO}/pulls/comments{{/number}}") },
                "commits": { "href": format!("{api}/commits") }, "statuses": { "href": statuses },
            },
            "author_association": "MEMBER", "auto_merge": null, "active_lock_reason": null,
        })
    }

    /// The pull request with the fields that only `pull_request` events have.
    fn full_pull_request(&self, head: usize, step: i64, merged: bool) -> Value {
        let mut value = self.pull_request(&self.heads[head], step, merged);
        let rest = json!({
            "merged": merged, "mergeable": null, "rebaseable": null, "mergeable_state": "unknown",
            "merged_by": merged.then(|| account(AUTHOR, "User")), "comments": 0,
            "review_comments": 0, "maintainer_can_modify": false, "commits": head + 1,
            "additions": 42, "deletions": 7, "changed_files": 3,
        });
        for (name, field) in rest.as_object().into_iter().flatten() {
            value[name.as_str()] = field.clone();
        }
        value
    }

    fn commit(&self, sha: &str, tree: &str, message: &str, step: i64) -> Value {
        let person = json!({
            "name": "The Octocat", "email": "octocat@example.com", "username": AUTHOR.0,
        });
        json!({
            "id": sha, "tree_id": tree, "distinct": true, "message": message,
            "timestamp": iso8601(self.start + step), "url": format!("{WEB}/{REPO}/commit/{sha}"),
            "author": person, "committer": person, "added": ["src/dedupe.ts"], "removed": [],
            "modified": ["src/webhook.ts"],
        })
    }

    /// A push of `commits`, the last of which is the new head of the branch.
    fn push(&self, branch: &str, before: &str, commits: &[Value]) -> Value {
        let after = commits.last().map_or(&Value::Null, |commit| &commit["id"]);
        let short = |sha: &str| sha[..12].to_owned();
        let mut repo = self.repository();
        // The one event in which these two are numbers.
        repo["created_at"] = json!(self.start - 300 * 86_400);
        repo["pushed_at"] = json!(self.start);
        repo["master_branch"] = json!("main");
        json!({
            "ref": format!("refs/heads/{branch}"), "before": before, "after": after,
            "repository": repo,
            "pusher": { "name": AUTHOR.0, "email": "octocat@example.com" },
            "sender": account(AUTHOR, "User"), "created": false, "deleted": false, "forced": false,
            "base_ref": null,
            "compare": format!(
                "{WEB}/{REPO}/compare/{}...{}", short(before), short(after.as_str().unwrap_or(before)),
            ),
            "commits": commits, "head_commit": commits.last(),
        })
    }

    fn event(&self, name: &'static str, body: Value) -> Spec {
        let (hook, repo) = (self.hook, self.repo);
        spec(name, move |ids, _| {
            let event = name.split('.').next().unwrap_or(name);
            (delivery_headers(ids, event, hook, repo), compact(&body))
        })
    }
}

fn delivery_headers(ids: &mut Ids, event: &str, hook: u64, repo: u64) -> BTreeMap<String, String> {
    headers(&[
        ("content-type", "application/json".to_owned()),
        ("user-agent", "GitHub-Hookshot/7c3a1e5".to_owned()),
        ("x-github-delivery", ids.uuid()),
        ("x-github-event", event.to_owned()),
        ("x-github-hook-id", hook.to_string()),
        ("x-github-hook-installation-target-id", repo.to_string()),
        (
            "x-github-hook-installation-target-type",
            "repository".to_owned(),
        ),
    ])
}

pub(super) fn pull_request_lifecycle(ids: &mut Ids, end_sec: i64) -> Vec<Spec> {
    let chain = Chain::new(ids, end_sec - 4);
    let [opened, pushed] = &chain.heads;
    let about = |action: &str, pull_request: Value| {
        json!({
            "action": action, "number": chain.number, "pull_request": pull_request,
            "repository": chain.repository(), "sender": account(AUTHOR, "User"),
        })
    };
    let mut synchronize = about("synchronize", chain.full_pull_request(1, 1, false));
    synchronize["before"] = json!(opened);
    synchronize["after"] = json!(pushed);

    let pull = format!("{API}/repos/{REPO}/pulls/{}", chain.number);
    let review_page = format!(
        "{WEB}/{REPO}/pull/{}#pullrequestreview-{}",
        chain.number, chain.review
    );
    let reviewed_at = iso8601(chain.start + 2);
    let review = json!({
        "action": "submitted",
        "review": {
            "id": chain.review, "node_id": format!("PRR_kwDO{}", chain.node),
            "user": account(REVIEWER, "User"), "body": null, "commit_id": pushed,
            "submitted_at": reviewed_at, "updated_at": reviewed_at, "state": "approved",
            "html_url": review_page, "pull_request_url": pull, "author_association": "MEMBER",
            "_links": { "html": { "href": review_page }, "pull_request": { "href": pull } },
        },
        "pull_request": chain.pull_request(pushed, 2, false),
        "repository": chain.repository(), "sender": account(REVIEWER, "User"),
    });
    let merged = format!(
        "Merge pull request #{} from acme/{BRANCH}\n\n{TITLE}",
        chain.number
    );
    let commits = [
        chain.commit(opened, &chain.trees[0], TITLE, 0),
        chain.commit(
            pushed,
            &chain.trees[1],
            "Test it with a repeated delivery",
            1,
        ),
        chain.commit(&chain.merge, &chain.trees[1], &merged, 3),
    ];
    vec![
        chain.event(
            "pull_request.opened",
            about("opened", chain.full_pull_request(0, 0, false)),
        ),
        chain.event("pull_request.synchronize", synchronize),
        chain.event("pull_request_review.submitted", review),
        chain.event(
            "pull_request.closed",
            about("closed", chain.full_pull_request(1, 3, true)),
        ),
        chain.event("push", chain.push("main", &chain.base, &commits)),
    ]
}

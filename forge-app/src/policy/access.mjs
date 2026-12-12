// Authorization checks executed AS THE CURRENT USER (never asApp), so Jira
// itself enforces the real permission. Both functions return a strict boolean
// and FAIL CLOSED: any thrown error, non-OK response, unexpected shape, or
// identity mismatch results in `false` (denied).
//
// Forge API compatibility (verified against installed @forge/api@8.6.0):
//  - `api.asUser().requestJira(route\`...\`)` performs a user-context REST call.
//  - `authorize().onJiraIssue(id)` returns a record whose `canEdit` key is a
//    PermissionCheck mapped to EDIT_ISSUES. canEdit() resolves to
//    `boolean | object`, so callers must compare strictly against `true`.
//
// Callers (resolvers) must additionally gate on a strict `=== true` result.

import api, { route, authorize } from '@forge/api';

/**
 * Can the current user VIEW this issue?
 *
 * Strategy: GET the issue as the user, requesting only the id field. Jira
 * returns 404 (not 403) when the user cannot see an issue, so any non-OK status
 * means "not visible". We additionally verify the returned id matches the
 * requested canonical id to guard against redirect/alias surprises.
 *
 * @param {string} issueId canonical positive-integer issue id
 * @returns {Promise<boolean>} true only when visible and ids match
 */
export async function assertCanViewIssue(issueId) {
  try {
    const response = await api
      .asUser()
      .requestJira(route`/rest/api/3/issue/${issueId}?fields=id`);

    if (!response.ok) {
      return false; // 401/403/404 => treat as not visible
    }

    const body = await response.json();
    // The REST API returns the issue id as a string. Require an exact match.
    return body?.id === issueId;
  } catch {
    return false; // fail closed on any error
  }
}

/**
 * Can the current user EDIT this issue?
 *
 * Uses the Forge Authorize API, which wraps the Jira permissions API in the
 * current user's context (no asApp escalation). canEdit() can resolve to a
 * non-boolean object, so we normalize to a strict boolean here.
 *
 * @param {string} issueId canonical positive-integer issue id
 * @returns {Promise<boolean>} true only when canEdit resolves strictly to true
 */
export async function assertCanEditIssue(issueId) {
  try {
    const result = await authorize().onJiraIssue(issueId).canEdit();
    return result === true;
  } catch {
    return false; // fail closed on any error
  }
}

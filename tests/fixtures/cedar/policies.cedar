// Synthetic Milestone 3 TEST policy set. Not a production policy.
// Workspace "test-workspace", agent "test-agent". Every rule names an exact
// principal, action, and resource scope; there is no wildcard permit.

// Root listing only. Grants no subdirectory listing.
@id("list-root")
permit (
  principal == Agent::"test-agent",
  action == Action::"list_files",
  resource == Workspace::"test-workspace"
)
when { context.workspaceId == "test-workspace" };

// Exactly one directory: not its parent, siblings, or children.
@id("list-public")
permit (
  principal == Agent::"test-agent",
  action == Action::"list_files",
  resource == Directory::"test-workspace/public"
)
when { resource.workspaceId == context.workspaceId };

// Files anywhere under public/.
@id("read-public")
permit (
  principal == Agent::"test-agent",
  action == Action::"read_file",
  resource is File in Directory::"test-workspace/public"
)
when { resource.workspaceId == context.workspaceId };

// Files anywhere under drafts/.
@id("write-drafts")
permit (
  principal == Agent::"test-agent",
  action == Action::"write_file",
  resource is File in Directory::"test-workspace/drafts"
)
when { resource.workspaceId == context.workspaceId };

// Explicit hard deny; overrides read-public and write-drafts. Matches on the
// case-insensitive pathKey, so SECRET.txt and SeCrEt.txt are denied too.
@id("forbid-secret-files")
forbid (principal, action, resource is File)
when { resource.pathKey like "*secret*" };

// Explicit hard deny for a whole directory subtree. Entity IDs are pathKeys, so
// this also covers drafts/Private, drafts/PRIVATE, and everything below them.
@id("forbid-drafts-private")
forbid (principal, action, resource in Directory::"test-workspace/drafts/private");

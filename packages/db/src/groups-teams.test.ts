import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  AuthRepository,
  applyInitialMigration,
  ChatAgentRepository,
  CORE_MIGRATIONS,
  createLocalD1Database,
  GROUPS_TEAMS_AND_APP_ACCESS_MIGRATION_SQL,
  IdpOpsRepository,
  type LocalD1Database,
  MailRepository,
  TOWER_MIGRATIONS,
} from "./index.ts";

describe("@tower/db — Migration 0005: First-Class Workspace Groups/Teams & IdP App access_policy", () => {
  let db: LocalD1Database;
  let authRepo: AuthRepository;
  let opsRepo: IdpOpsRepository;
  let mailRepo: MailRepository;
  let chatRepo: ChatAgentRepository;

  beforeEach(async () => {
    db = createLocalD1Database();
    await applyInitialMigration(db);
    authRepo = new AuthRepository(db);
    opsRepo = new IdpOpsRepository(db);
    mailRepo = new MailRepository(db);
    chatRepo = new ChatAgentRepository(db);
  });

  afterEach(() => {
    db.close();
  });

  it("keeps embedded GROUPS_TEAMS_AND_APP_ACCESS_MIGRATION_SQL byte-for-byte identical to migrations/core/0005_groups_teams_and_app_access.sql and registers columns", async () => {
    const migrationPath = resolve(
      import.meta.dirname,
      "../migrations/core/0005_groups_teams_and_app_access.sql",
    );
    const fileSql = readFileSync(migrationPath, "utf8");
    expect(GROUPS_TEAMS_AND_APP_ACCESS_MIGRATION_SQL).toBe(fileSql);

    expect(CORE_MIGRATIONS.some((m) => m.filename === "0005_groups_teams_and_app_access.sql")).toBe(
      true,
    );
    expect(TOWER_MIGRATIONS.some((m) => m.id === "core:0005_groups_teams_and_app_access.sql")).toBe(
      true,
    );

    const { results: groupCols } = await db
      .prepare("PRAGMA table_info(scim_groups)")
      .all<{ name: string }>();
    const groupColNames = new Set(groupCols.map((c) => c.name));
    expect(groupColNames.has("description")).toBe(true);
    expect(groupColNames.has("linked_distribution_list_id")).toBe(true);
    expect(groupColNames.has("linked_chat_channel_id")).toBe(true);

    const { results: appCols } = await db
      .prepare("PRAGMA table_info(idp_applications)")
      .all<{ name: string }>();
    const appColNames = new Set(appCols.map((c) => c.name));
    expect(appColNames.has("access_policy")).toBe(true);

    // CHECK constraint rejects invalid access_policy values
    const now = "2026-12-01T00:00:00.000Z";
    await expect(
      db
        .prepare(
          `INSERT INTO idp_applications (
            id, name, slug, protocol, access_policy, created_at, updated_at
          ) VALUES ('app_bad', 'Bad App', 'bad-app', 'oidc', 'invalid_policy', ?, ?)`,
        )
        .bind(now, now)
        .run(),
    ).rejects.toThrow();
  });

  it("supports full WorkspaceGroup CRUD on scim_groups, member filtering, ordering, and deletion", async () => {
    const alice = await authRepo.createUser({
      email: "alice@teams.example",
      displayName: "Alice",
    });
    const bob = await authRepo.createUser({
      email: "bob@teams.example",
      displayName: "Bob",
    });
    const disabledUser = await authRepo.createUser({
      email: "disabled@teams.example",
      displayName: "Disabled User",
    });
    await db.prepare("UPDATE users SET disabled = 1 WHERE id = ?").bind(disabledUser.id).run();

    // Create two groups out of alphabetical order to verify display_name ASC sorting
    const support = await opsRepo.createWorkspaceGroup({
      displayName: "Support",
      description: "Customer support team",
      memberUserIds: [bob.id, disabledUser.id, "usr_nonexistent", bob.id],
    });
    expect(support.id.startsWith("grp_")).toBe(true);
    expect(support.etag).toMatch(/^W\/"etag_/);
    expect(support.displayName).toBe("Support");
    expect(support.description).toBe("Customer support team");
    expect(support.externalId).toBeNull();
    expect(support.memberUserIds).toEqual([bob.id]);
    expect(support.memberCount).toBe(1);
    expect(support.linkedDistributionListId).toBeNull();
    expect(support.linkedChatChannelId).toBeNull();

    const eng = await opsRepo.createWorkspaceGroup({
      displayName: "Engineering",
      description: "Core product engineering",
      memberUserIds: [alice.id, bob.id],
    });

    const listed = await opsRepo.listWorkspaceGroups();
    expect(listed.map((g) => g.displayName)).toEqual(["Engineering", "Support"]);
    expect(listed[0]?.memberCount).toBe(2);
    expect(listed[0]?.memberUserIds).toEqual([alice.id, bob.id].sort());
    expect(listed[1]?.memberCount).toBe(1);
    expect(listed[1]?.memberUserIds).toEqual([bob.id]);

    // Update metadata & verify etag bumps
    const updated = await opsRepo.updateWorkspaceGroup(eng.id, {
      displayName: "Core Engineering",
      description: "Platform & product engineering",
    });
    expect(updated).not.toBeNull();
    expect(updated?.displayName).toBe("Core Engineering");
    expect(updated?.description).toBe("Platform & product engineering");
    expect(updated?.etag).not.toBe(eng.etag);
    expect(updated?.memberUserIds).toEqual([alice.id, bob.id].sort());

    // Non-existent update returns null
    expect(await opsRepo.updateWorkspaceGroup("grp_missing", { displayName: "Ghost" })).toBeNull();

    // Replace members (filters out disabled & invalid users, bumps etag)
    const afterMembers = await opsRepo.setWorkspaceGroupMembers(eng.id, [
      alice.id,
      disabledUser.id,
      "usr_missing",
    ]);
    expect(afterMembers).not.toBeNull();
    expect(afterMembers?.memberUserIds).toEqual([alice.id]);
    expect(afterMembers?.memberCount).toBe(1);
    expect(afterMembers?.etag).not.toBe(updated?.etag);

    expect(await opsRepo.setWorkspaceGroupMembers("grp_missing", [alice.id])).toBeNull();

    // Delete group cascades scim_group_members
    expect(await opsRepo.deleteWorkspaceGroup("grp_missing")).toBe(false);
    expect(await opsRepo.deleteWorkspaceGroup(support.id)).toBe(true);
    expect(await opsRepo.getWorkspaceGroupById(support.id)).toBeNull();

    const { results: remainingSupportMembers } = await db
      .prepare("SELECT user_id FROM scim_group_members WHERE group_id = ?")
      .bind(support.id)
      .all<{ user_id: string }>();
    expect(remainingSupportMembers).toEqual([]);
  });

  it("synchronizes linkedDistributionListId and linkedChatChannelId additively without removing manual members", async () => {
    const owner = await authRepo.createUser({
      email: "owner@sync.example",
      displayName: "Owner",
      role: "super_admin",
    });
    const alice = await authRepo.createUser({
      email: "alice@sync.example",
      displayName: "Alice",
    });
    const bob = await authRepo.createUser({
      email: "bob@sync.example",
      displayName: "Bob",
    });
    const carol = await authRepo.createUser({
      email: "carol@sync.example",
      displayName: "Carol",
    });

    const domain = await mailRepo.createDomain({
      hostname: "sync.example",
      status: "active",
      inboundEnabled: true,
      outboundEnabled: true,
    });
    const teamList = await mailRepo.createDistributionList({
      domainId: domain.id,
      domainHostname: domain.hostname,
      localPart: "platform",
      displayName: "Platform Team List",
      ownerUserId: owner.id,
      members: [{ memberType: "external", memberValue: "contractor@outside.example" }],
    });

    const teamChannel = await chatRepo.createChannel({
      slug: "platform-team",
      name: "Platform Team",
      kind: "private",
      createdBy: owner.id,
    });
    await chatRepo.addChannelMember(teamChannel.id, owner.id, "owner");

    // 1. Creating a group with links automatically syncs initial members (including owner role preservation)
    const group = await opsRepo.createWorkspaceGroup({
      displayName: "Platform",
      description: "Platform infrastructure team",
      memberUserIds: [owner.id, alice.id],
      linkedDistributionListId: teamList.id,
      linkedChatChannelId: teamChannel.id,
    });
    expect(group.linkedDistributionListId).toBe(teamList.id);
    expect(group.linkedChatChannelId).toBe(teamChannel.id);

    const { results: dlMembersAfterCreate } = await db
      .prepare(
        "SELECT member_type, member_value, can_send FROM distribution_list_members WHERE list_id = ? ORDER BY member_value ASC",
      )
      .bind(teamList.id)
      .all<{ member_type: string; member_value: string; can_send: number }>();
    expect(dlMembersAfterCreate).toEqual([
      { member_type: "email", member_value: "alice@sync.example", can_send: 1 },
      { member_type: "external", member_value: "contractor@outside.example", can_send: 1 },
      { member_type: "email", member_value: "owner@sync.example", can_send: 1 },
    ]);

    const { results: chMembersAfterCreate } = await db
      .prepare(
        "SELECT user_id, role FROM chat_channel_members WHERE channel_id = ? ORDER BY user_id ASC",
      )
      .bind(teamChannel.id)
      .all<{ user_id: string; role: string }>();
    const chRoleByUser = new Map(chMembersAfterCreate.map((m) => [m.user_id, m.role]));
    expect(chRoleByUser.get(owner.id)).toBe("owner");
    expect(chRoleByUser.get(alice.id)).toBe("member");
    expect(chRoleByUser.size).toBe(2);

    // 2. Adding Bob via setWorkspaceGroupMembers syncs Bob into both the list and channel without removing Alice or manual entries
    await opsRepo.setWorkspaceGroupMembers(group.id, [owner.id, bob.id]);

    const { results: dlMembersAfterSet } = await db
      .prepare(
        "SELECT member_value FROM distribution_list_members WHERE list_id = ? ORDER BY member_value ASC",
      )
      .bind(teamList.id)
      .all<{ member_value: string }>();
    expect(dlMembersAfterSet.map((m) => m.member_value)).toEqual([
      "alice@sync.example",
      "bob@sync.example",
      "contractor@outside.example",
      "owner@sync.example",
    ]);

    const { results: chMembersAfterSet } = await db
      .prepare("SELECT user_id FROM chat_channel_members WHERE channel_id = ? ORDER BY user_id ASC")
      .bind(teamChannel.id)
      .all<{ user_id: string }>();
    expect(chMembersAfterSet.map((m) => m.user_id)).toEqual([owner.id, alice.id, bob.id].sort());

    // 3. Linking a group later via updateWorkspaceGroup also syncs existing group members
    const secondChannel = await chatRepo.createChannel({
      slug: "design-team",
      name: "Design Team",
      kind: "public",
      createdBy: owner.id,
    });
    const designGroup = await opsRepo.createWorkspaceGroup({
      displayName: "Design",
      memberUserIds: [carol.id],
    });
    const linkedDesign = await opsRepo.updateWorkspaceGroup(designGroup.id, {
      linkedChatChannelId: secondChannel.id,
    });
    expect(linkedDesign?.linkedChatChannelId).toBe(secondChannel.id);

    const carolInDesignCh = await chatRepo.getChannelMember(secondChannel.id, carol.id);
    expect(carolInDesignCh?.userId).toBe(carol.id);
    expect(carolInDesignCh?.role).toBe("member");

    // 4. Deleting a linked distribution list or chat channel sets the FK column to NULL (ON DELETE SET NULL)
    await db.prepare("DELETE FROM distribution_lists WHERE id = ?").bind(teamList.id).run();
    await db.prepare("DELETE FROM chat_channels WHERE id = ?").bind(teamChannel.id).run();
    const afterCascadeNull = await opsRepo.getWorkspaceGroupById(group.id);
    expect(afterCascadeNull?.linkedDistributionListId).toBeNull();
    expect(afterCascadeNull?.linkedChatChannelId).toBeNull();
  });

  it("persists accessPolicy ('all_users' vs 'restricted') in createIdpApp and updateIdpApp", async () => {
    const group = await opsRepo.createWorkspaceGroup({
      displayName: "Finance",
      description: "Finance team",
    });

    // Default accessPolicy when omitted is 'all_users'
    const defaultApp = await opsRepo.createIdpApp({
      name: "Company Wiki",
      slug: "company-wiki",
      protocol: "oidc",
      clientId: "client_wiki_001",
      redirectUris: ["https://wiki.example/callback"],
    });
    expect(defaultApp.accessPolicy).toBe("all_users");
    expect(defaultApp.assignedGroups).toEqual([]);

    // Explicit 'restricted' accessPolicy on create
    const restrictedApp = await opsRepo.createIdpApp({
      name: "Finance ERP",
      slug: "finance-erp",
      protocol: "saml2",
      samlAcsUrl: "https://erp.example/saml/acs",
      samlEntityId: "https://erp.example/saml/metadata",
      accessPolicy: "restricted",
      assignedGroups: [group.id],
    });
    expect(restrictedApp.accessPolicy).toBe("restricted");
    expect(restrictedApp.assignedGroups).toEqual([group.id]);

    // Toggle accessPolicy & metadata via updateIdpApp
    const nowRestricted = await opsRepo.updateIdpApp(defaultApp.id, {
      name: "Internal Wiki",
      accessPolicy: "restricted",
      assignedGroups: [group.id],
      disabled: true,
    });
    expect(nowRestricted).not.toBeNull();
    expect(nowRestricted?.name).toBe("Internal Wiki");
    expect(nowRestricted?.accessPolicy).toBe("restricted");
    expect(nowRestricted?.assignedGroups).toEqual([group.id]);
    expect(nowRestricted?.disabled).toBe(true);

    const backToAll = await opsRepo.updateIdpApp(defaultApp.id, {
      accessPolicy: "all_users",
      disabled: false,
    });
    expect(backToAll?.accessPolicy).toBe("all_users");
    expect(backToAll?.disabled).toBe(false);

    // Reload from DB & listIdpApps to confirm persistence
    const reloaded = await opsRepo.getIdpAppById(restrictedApp.id);
    expect(reloaded?.accessPolicy).toBe("restricted");

    const allApps = await opsRepo.listIdpApps();
    const bySlug = new Map(allApps.map((a) => [a.slug, a]));
    expect(bySlug.get("company-wiki")?.accessPolicy).toBe("all_users");
    expect(bySlug.get("finance-erp")?.accessPolicy).toBe("restricted");

    // Non-existent app update returns null
    expect(await opsRepo.updateIdpApp("app_missing", { accessPolicy: "restricted" })).toBeNull();
  });
});

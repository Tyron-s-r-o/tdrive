-- Shared folders in tDrive (phase 40, docs/format/shared-folders.md, SERVER-SPEC 13.9).
--
-- A shared folder is a space of kind 'folder' in the same tables as shared albums. The kind is
-- fixed by the genesis entry (`space_kind` of its clear body); every existing space is an album.
-- Members of a folder carry a permission set by the owner's AddMember (`perm`) and SetPermission
-- entries: 'read' members may read but not append item entries (0x10–0x12) or write the inbox.
-- Album members are always 'edit'. Both columns are additive with defaults: existing rows stay
-- albums with 'edit' members, nothing else changes.
ALTER TABLE spaces ADD COLUMN kind TEXT NOT NULL DEFAULT 'album'
    CHECK (kind IN ('album', 'folder'));
ALTER TABLE space_members ADD COLUMN permission TEXT NOT NULL DEFAULT 'edit'
    CHECK (permission IN ('read', 'edit'));

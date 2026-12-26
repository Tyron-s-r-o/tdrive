# Migrations

Applied in order when the server starts, forward only. **Files that are here never change**, not even
in a comment: the database keeps a checksum of each, and the server refuses to start if one differs.
A change is a new file with the next number.

That is also why some comments still name internal notes (`.planning/…`, "phase 25") that are not
part of this repository. They can be ignored.

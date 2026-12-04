//! Columns and the path-change table for successor generations. Existing rows
//! keep the neutral value: what was not recorded when they were written stays
//! unknown. The only backfill is a repository's last fresh review, taken from
//! the activation of its active generation.

pub(super) const SUCCESSOR_GENERATIONS: &str = "
ALTER TABLE review_generations ADD COLUMN carry_basis TEXT
    CHECK (carry_basis IN ('fresh_requested','fresh_interval','fresh_ancestry','fresh_manifest',
                           'fresh_security_model','fresh_limit','carried'));
ALTER TABLE review_generations ADD COLUMN predecessor_ancestry TEXT
    CHECK (predecessor_ancestry IN ('descendant','not_descendant','unknown'));
ALTER TABLE review_generations ADD COLUMN profile_created_at INTEGER;

ALTER TABLE review_unit_results ADD COLUMN carried_from_result_id INTEGER
    REFERENCES review_unit_results(review_unit_result_id) ON DELETE SET NULL;
ALTER TABLE review_unit_results ADD COLUMN carry_depth INTEGER NOT NULL DEFAULT 0
    CHECK (carry_depth >= 0);
ALTER TABLE review_unit_results ADD COLUMN carry_base_commit_sha TEXT;
ALTER TABLE review_unit_results ADD COLUMN carry_rationale TEXT;
ALTER TABLE review_unit_results ADD COLUMN original_created_at INTEGER;
ALTER TABLE review_unit_results ADD COLUMN origin_review_unit_id INTEGER;
ALTER TABLE review_unit_results ADD COLUMN origin_assignment_epoch INTEGER;
ALTER TABLE review_unit_results ADD COLUMN carried_refs TEXT;

ALTER TABLE review_units ADD COLUMN impact_state TEXT
    CHECK (impact_state IN ('pending','carry','re_review','retire'));
ALTER TABLE review_units ADD COLUMN impact_rationale TEXT;
ALTER TABLE review_units ADD COLUMN removed_refs TEXT;

ALTER TABLE leads ADD COLUMN carried_from_lead_id INTEGER
    REFERENCES leads(lead_id) ON DELETE SET NULL;
ALTER TABLE leads ADD COLUMN original_created_at INTEGER;
ALTER TABLE leads ADD COLUMN origin_review_unit_id INTEGER;
ALTER TABLE leads ADD COLUMN carry_base_commit_sha TEXT;
ALTER TABLE leads ADD COLUMN carried_source_refs TEXT;

ALTER TABLE review_campaigns ADD COLUMN fresh_reason TEXT
    CHECK (fresh_reason IN ('requested','interval'));
ALTER TABLE review_campaigns ADD COLUMN pending_follow_up TEXT;

ALTER TABLE registered_repos ADD COLUMN fresh_review_interval_seconds INTEGER
    CHECK (fresh_review_interval_seconds > 0);
ALTER TABLE registered_repos ADD COLUMN last_fresh_review_at INTEGER;
UPDATE registered_repos SET last_fresh_review_at = (
    SELECT g.activated_at FROM review_generations g
    WHERE g.repo_id = registered_repos.id AND g.state = 'active'
);

CREATE TABLE generation_path_changes (
    generation_id INTEGER NOT NULL REFERENCES review_generations(generation_id) ON DELETE CASCADE,
    position      INTEGER NOT NULL CHECK (position >= 0),
    kind          TEXT NOT NULL CHECK (kind IN ('added','changed','deleted','moved')),
    old_path      BLOB CHECK (old_path IS NULL OR (typeof(old_path) = 'blob' AND length(old_path) BETWEEN 1 AND 65536)),
    new_path      BLOB CHECK (new_path IS NULL OR (typeof(new_path) = 'blob' AND length(new_path) BETWEEN 1 AND 65536)),
    handled       INTEGER NOT NULL DEFAULT 0 CHECK (handled IN (0,1)),
    PRIMARY KEY (generation_id, position),
    CHECK (CASE kind
        WHEN 'added'   THEN old_path IS NULL AND new_path IS NOT NULL
        WHEN 'deleted' THEN old_path IS NOT NULL AND new_path IS NULL
        WHEN 'changed' THEN old_path IS NOT NULL AND new_path IS NOT NULL AND old_path = new_path
        WHEN 'moved'   THEN old_path IS NOT NULL AND new_path IS NOT NULL AND old_path <> new_path
        ELSE 0
    END)
);
CREATE INDEX idx_generation_path_changes_unhandled
    ON generation_path_changes(generation_id, position) WHERE handled = 0;
";

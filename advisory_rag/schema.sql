CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS advisories (
    id          text PRIMARY KEY,
    issue       text NOT NULL,          -- shared by records that describe the same vulnerability
    aliases     text[] NOT NULL,
    summary     text NOT NULL,
    details     text NOT NULL,
    severity    text NOT NULL,
    published   timestamptz NOT NULL,
    withdrawn   boolean NOT NULL,
    packages    text NOT NULL,
    searchable  boolean NOT NULL DEFAULT false,  -- one record per issue goes in the search index
    embedding   vector(384),
    words       tsvector GENERATED ALWAYS AS (
        to_tsvector('english', packages || ' ' || summary || ' ' || left(details, 4000))
    ) STORED
);
CREATE INDEX IF NOT EXISTS advisories_issue ON advisories (issue);
CREATE INDEX IF NOT EXISTS advisories_aliases ON advisories USING gin (aliases);

CREATE TABLE IF NOT EXISTS affected (
    advisory_id text NOT NULL REFERENCES advisories ON DELETE CASCADE,
    package     text NOT NULL,
    versions    text[] NOT NULL,
    ranges      jsonb NOT NULL,
    PRIMARY KEY (advisory_id, package)
);
CREATE INDEX IF NOT EXISTS affected_package ON affected (package);

CREATE TABLE IF NOT EXISTS sync_state (
    singleton   boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    modified    text NOT NULL            -- newest entry already loaded from modified_id.csv
);

-- BM25 with the usual k1 = 1.2 and b = 0.75, worked out ahead of time for each word of each
-- advisory. A search then only adds up the weights of the words in the question.
CREATE MATERIALIZED VIEW IF NOT EXISTS word_weights AS
WITH counts AS (
    SELECT id, lexeme AS word, cardinality(positions) AS frequency
    FROM advisories, unnest(words) WHERE searchable
), documents AS (
    SELECT id, sum(frequency) / avg(sum(frequency)) OVER () AS relative_length,
           count(*) OVER () AS total
    FROM counts GROUP BY id
), words AS (
    SELECT word, count(*) AS containing FROM counts GROUP BY word
)
SELECT word, id AS advisory_id,
       ln(1 + (total - containing + 0.5) / (containing + 0.5))
       * frequency * 2.2 / (frequency + 1.2 * (0.25 + 0.75 * relative_length)) AS weight
FROM counts JOIN documents USING (id) JOIN words USING (word);
CREATE INDEX IF NOT EXISTS word_weights_word ON word_weights (word);

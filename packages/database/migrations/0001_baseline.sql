-- M0 baseline: extensions + schema migration bookkeeping. Domain tables arrive with M1+.
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

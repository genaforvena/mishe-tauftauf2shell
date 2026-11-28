\pset pager off
\set QUIET 1
CREATE OR REPLACE FUNCTION tds_probe(integer, bytea, integer)
RETURNS text AS '$libdir/tds_probe', 'tds_probe' LANGUAGE C STRICT;
CREATE OR REPLACE FUNCTION tds_probe_chain(integer, bytea, integer)
RETURNS text AS '$libdir/tds_probe', 'tds_probe_chain' LANGUAGE C STRICT;
\set QUIET 0

\echo VULN_A
SELECT tds_probe(4096, decode(repeat('deadbeefcafebabe', 512), 'hex'), 0);

\echo VULN_B
SELECT tds_probe(4096, decode(repeat('0123456789abcdef', 512), 'hex'), 0);

\echo VULN_1050
SELECT tds_probe(1050, decode(repeat('de', 1050), 'hex'), 0);

\echo FIXED
SELECT tds_probe(4096, decode(repeat('deadbeefcafebabe', 512), 'hex'), 1);

\echo SAFE
SELECT tds_probe(512, decode(repeat('deadbeefcafebabe', 128), 'hex'), 2);

\echo CHAIN_VULN
SELECT tds_probe_chain(4096, decode(repeat('deadbeefcafebabe', 512), 'hex'), 0);

\echo CHAIN_FIXED
SELECT tds_probe_chain(4096, decode(repeat('deadbeefcafebabe', 512), 'hex'), 1);

/* Lab-only stub: satisfies the PLtsql_protocol_plugin rendezvous so the real
 * babelfishpg_tds wire-protocol extension can run without building ANTLR and
 * the TSQL executor.  The vulnerable ParsePreLoginRequest is the real
 * BABEL_4_8_0 code; this stub only supplies callbacks that prelogin parsing
 * never calls.  Not a Babelfish SQL server. */
#include "postgres.h"
#include "fmgr.h"
#include "miscadmin.h"

PG_MODULE_MAGIC;

static char plugin_storage[4096];

void _PG_init(void);
void _PG_fini(void);

void
_PG_init(void)
{
	void	  **slot;

	if (!process_shared_preload_libraries_in_progress)
		ereport(ERROR,
				(errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
				 errmsg("tds_stub must be loaded via shared_preload_libraries")));

	slot = find_rendezvous_variable("PLtsql_protocol_plugin");
	*slot = plugin_storage;
	elog(LOG, "tds_stub: PLtsql_protocol_plugin rendezvous published");
}

void
_PG_fini(void)
{
}

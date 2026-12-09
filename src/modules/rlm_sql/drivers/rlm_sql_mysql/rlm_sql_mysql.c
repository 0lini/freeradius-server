/*
 *   This program is free software; you can redistribute it and/or modify
 *   it under the terms of the GNU General Public License as published by
 *   the Free Software Foundation; either version 2 of the License, or (at
 *   your option) any later version.
 *
 *   This program is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *   GNU General Public License for more details.
 *
 *   You should have received a copy of the GNU General Public License
 *   along with this program; if not, write to the Free Software
 *   Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301, USA
 */

/**
 * $Id$
 * @file rlm_sql_mysql.c
 * @brief MySQL driver.
 *
 * @copyright 2014-2015 Arran Cudbard-Bell (a.cudbardb@freeradius.org)
 * @copyright 2000-2007,2015 The FreeRADIUS server project
 * @copyright 2000 Mike Machado (mike@innercite.com)
 * @copyright 2000 Alan DeKok (aland@freeradius.org)
 */
RCSID("$Id$")

#define LOG_PREFIX log_prefix

#include <freeradius-devel/server/base.h>
#include <freeradius-devel/util/debug.h>

#include <sys/stat.h>

#include "config.h"

#ifdef HAVE_MYSQL_MYSQL_H
#  include <mysql/errmsg.h>
DIAG_OFF(strict-prototypes)	/* Seen with homebrew mysql client 5.7.13 */
#  include <mysql/mysql.h>
DIAG_ON(strict-prototypes)
#  include <mysql/mysqld_error.h>
#elif defined(HAVE_MYSQL_H)
#  include <errmsg.h>
DIAG_OFF(strict-prototypes)	/* Seen with homebrew mysql client 5.7.13 */
#  include <mysql.h>
DIAG_ON(strict-prototypes)
#  include <mysqld_error.h>
#endif

#include "rlm_sql.h"
#include "rlm_sql_trunk.h"

typedef enum : uint8_t {
	SERVER_WARNINGS_AUTO = 0,
	SERVER_WARNINGS_YES,
	SERVER_WARNINGS_NO
} rlm_sql_mysql_warnings;

static fr_table_num_sorted_t const server_warnings_table[] = {
	{ L("auto"),	SERVER_WARNINGS_AUTO	},
	{ L("no"),		SERVER_WARNINGS_NO	},
	{ L("yes"),	SERVER_WARNINGS_YES	}
};
static size_t server_warnings_table_len = NUM_ELEMENTS(server_warnings_table);

/** The most statements which are kept prepared on one connection
 *
 * A statement is the text of a query from the configuration, so there are normally only a
 * few of them.  If a query has data expanded into its text, i.e. with %sql.safe(...), then
 * each value is a different statement.  The limit stops those filling the memory of the
 * database server.  Past it, the statement which was used longest ago is closed to make
 * room for the new one.
 */
#define SQL_MYSQL_STMT_MAX	256

/** A statement which has been prepared on a connection
 *
 */
typedef struct {
	fr_rb_node_t	node;			//!< Entry in the tree of statements for the connection.
	fr_dlist_t	entry;			//!< Entry in the list of statements, most recently used first.
	char const	*query;			//!< Text of the statement, which is what identifies it.
	size_t		len;			//!< Length of the text.
	MYSQL_STMT	*stmt;			//!< The prepared statement.
} rlm_sql_mysql_stmt_t;

/** What a connection is waiting for, when it's running a query
 */
typedef enum {
	SQL_MYSQL_OP_NONE = 0,
	SQL_MYSQL_OP_PREPARE,			//!< The server is preparing the statement for the query.
	SQL_MYSQL_OP_EXECUTE,			//!< The server is running the prepared statement.
	SQL_MYSQL_OP_TEXT			//!< The server is running the query as text, because it's
						///< one which can't be prepared.
} rlm_sql_mysql_op_t;

typedef struct {
	MYSQL		db;			//!< Structure representing connection details.
	MYSQL		*sock;			//!< Connection details as returned by connection init functions.
	MYSQL_RES	*result;		//!< Result from most recent query.

	fr_rb_tree_t	*stmts;			//!< Statements prepared on this connection.  Prepared
						///< statements belong to a session, so each connection
						///< has its own.
	fr_dlist_head_t	stmt_lru;		//!< The statements in #stmts, most recently used first.
	rlm_sql_mysql_stmt_t *stmt;		//!< Statement for the current query.  NULL if the query
						///< is being run as text.
	bool		stmt_cached;		//!< #stmt is in #stmts.  If it isn't, it's closed when
						///< the query is finished.
	bool		reprepared;		//!< The statement for the current query was prepared
						///< again, after the server rejected the cached one.
	rlm_sql_mysql_op_t op;			//!< What the current query is waiting for.
	MYSQL_RES	*meta;			//!< Description of the columns #stmt returns.
	unsigned int	num_fields;		//!< How many columns #stmt returns.
	unsigned long	*lengths;		//!< Lengths of the columns in the current row of #stmt.
	my_bool		*nulls;			//!< Which columns in the current row of #stmt are NULL.
	connection_t	*conn;			//!< Generic connection structure for this connection.
	int		fd;			//!< Our fd for this connection's I/O events.
	int		client_fd;		//!< Socket the client library last reported, for detecting fd changes.
	fr_sql_query_t	*query_ctx;		//!< Current query running on this connection.
	int		status;			//!< returned by the most recent non-blocking function call.
} rlm_sql_mysql_conn_t;

typedef struct {
	char const	*tls_ca_file;		//!< Path to the CA used to validate the server's certificate.
	char const	*tls_ca_path;		//!< Directory containing CAs that may be used to validate the
						//!< servers certificate.
	char const	*tls_certificate_file;	//!< Public certificate we present to the server.
	char const	*tls_private_key_file;	//!< Private key for the certificate we present to the server.

	char const	*tls_crl_file;		//!< Public certificate we present to the server.
	char const	*tls_crl_path;		//!< Private key for the certificate we present to the server.

	char const	*tls_cipher;		//!< Colon separated list of TLS ciphers for TLS <= 1.2.

	bool		tls_required;		//!< Require that the connection is encrypted.
	bool		tls_check_cert;		//!< Verify there's a trust relationship between the server's
						///< cert and one of the CAs we have configured.
	bool		tls_check_cert_cn;	//!< Verify that the CN in the server cert matches the host
						///< we passed to mysql_real_connect().

	char const	*warnings_str;		//!< Whether we always query the server for additional warnings.
	rlm_sql_mysql_warnings	warnings;	//!< mysql_warning_count() doesn't
						//!< appear to work with NDB cluster

	char const	*character_set;		//!< Character set to use on connections.
} rlm_sql_mysql_t;

typedef struct {
	MYSQL		db;			//!< Our copy of the connection details - holds the flags needed
						///< by mysql_real_escape_string()
	bool		ready;			//!< Has the db structure been populated.
	connection_t	*conn;			//!< Connection used to fetch server status.
} rlm_sql_mysql_esc_ctx_t;

static conf_parser_t tls_config[] = {
	{ FR_CONF_OFFSET_FLAGS("ca_file", CONF_FLAG_FILE_READABLE, rlm_sql_mysql_t, tls_ca_file) },
	{ FR_CONF_OFFSET_FLAGS("ca_path", CONF_FLAG_FILE_READABLE, rlm_sql_mysql_t, tls_ca_path) },
	{ FR_CONF_OFFSET_FLAGS("certificate_file", CONF_FLAG_FILE_READABLE, rlm_sql_mysql_t, tls_certificate_file) },
	{ FR_CONF_OFFSET_FLAGS("private_key_file", CONF_FLAG_FILE_READABLE, rlm_sql_mysql_t, tls_private_key_file) },
	{ FR_CONF_OFFSET_FLAGS("crl_file", CONF_FLAG_FILE_READABLE, rlm_sql_mysql_t, tls_crl_file) },
	{ FR_CONF_OFFSET_FLAGS("crl_path", CONF_FLAG_FILE_READABLE, rlm_sql_mysql_t, tls_crl_path) },
	/*
	 *	MySQL Specific TLS attributes
	 */
	{ FR_CONF_OFFSET("cipher", rlm_sql_mysql_t, tls_cipher) },

	/*
	 *	The closest thing we have to these options in other modules is
	 *	in rlm_rest.  rlm_ldap has its own bizarre option set.
	 *
	 *	There, the options can be toggled independently, here they can't
	 *	but for consistency we break them out anyway, and warn if the user
	 *	has provided an invalid list of flags.
	 */
	{ FR_CONF_OFFSET("tls_required", rlm_sql_mysql_t, tls_required) },
	{ FR_CONF_OFFSET("check_cert", rlm_sql_mysql_t, tls_check_cert) },
	{ FR_CONF_OFFSET("check_cert_cn", rlm_sql_mysql_t, tls_check_cert_cn) },
	CONF_PARSER_TERMINATOR
};

static const conf_parser_t driver_config[] = {
	{ FR_CONF_POINTER("tls", 0, CONF_FLAG_SUBSECTION, NULL), .subcs = (void const *) tls_config },

	{ FR_CONF_OFFSET("warnings", rlm_sql_mysql_t, warnings_str), .dflt = "auto" },
	{ FR_CONF_OFFSET("character_set", rlm_sql_mysql_t, character_set) },
	CONF_PARSER_TERMINATOR
};

/* Prototypes */
static sql_rcode_t sql_free_result(fr_sql_query_t *, rlm_sql_config_t const *);

static int mod_instantiate(module_inst_ctx_t const *mctx)
{
	rlm_sql_mysql_t		*inst = talloc_get_type_abort(mctx->mi->data, rlm_sql_mysql_t);
	int			warnings;
	char const		*log_prefix = mctx->mi->name;

	warnings = fr_table_value_by_str(server_warnings_table, inst->warnings_str, -1);
	if (warnings < 0) {
		ERROR("Invalid warnings value \"%s\", must be yes, no, or auto", inst->warnings_str);
		return -1;
	}
	inst->warnings = (rlm_sql_mysql_warnings)warnings;

	if (inst->tls_check_cert && !inst->tls_required) {
		WARN("Implicitly setting tls_required = yes, as tls_check_cert = yes");
		inst->tls_required = true;
	}
	if (inst->tls_check_cert_cn) {
		if (!inst->tls_required) {
			WARN("Implicitly setting tls_required = yes, as check_cert_cn = yes");
			inst->tls_required = true;
		}

		if (!inst->tls_check_cert) {
			WARN("Implicitly setting check_cert = yes, as check_cert_cn = yes");
			inst->tls_check_cert = true;
		}
	}
	return 0;
}

static void mod_unload(void)
{
	mysql_library_end();
}

static int mod_load(void)
{
	char const	*log_prefix = "rlm_sql_mysql";
	if (mysql_library_init(0, NULL, NULL)) {
		ERROR("libmysql initialisation failed");

		return -1;
	}

	INFO("libmysql version: %s", mysql_get_client_info());

	return 0;
}

/** Stop tracking our fd for a connection.
 *
 * Removes the event and closes our descriptor.  Safe to call repeatedly.
 */
static void sql_mysql_fd_release(rlm_sql_mysql_conn_t *c, fr_event_list_t *el)
{
	if (c->fd < 0) return;

	if (el) fr_event_fd_delete(el, c->fd, FR_EVENT_FILTER_IO);
	close(c->fd);
	c->fd = -1;
	c->client_fd = -1;
}

/** Track the socket actually being used by the client library.
 *
 * The client library owns its socket and potentially both closes and replaces
 * it without telling us during connection setup, meaning events are still
 * registered on the wrong fd.
 *
 * Create a dup() of the fd which gets used in the event list to avoid this
 * issue.
 *
 * Call after each mysql_real_connect_* call to ensure the correct fd is in
 * the event list.
 *
 * @param[in] c		connection to update.
 * @param[in] el	event list the old event is registered in, may be NULL if
 *			nothing is registered yet.
 * @return
 *	- 0 if the descriptor is unchanged or was updated.
 *	- -1 on error or if the library closed closed the connection.
 */
static int sql_mysql_fd_track(rlm_sql_mysql_conn_t *c, fr_event_list_t *el)
{
	char const	*log_prefix = c->conn->name;
	int		client_fd = mysql_get_socket(&c->db);

	if (client_fd == c->client_fd) return 0;    /* Still the same socket */

	sql_mysql_fd_release(c, el);

	/*
	 *	The library has finished with the socket entirely, which is what a
	 *	failed connect leaves behind.
	 */
	if (client_fd < 0){
		ERROR("MySQL error: %s", mysql_error(&c->db));
 		return -1;
	}

	c->fd = dup(client_fd);
	if (unlikely(c->fd < 0)) {
		ERROR("Failed duplicating MySQL socket %d: %s", client_fd, fr_syserror(errno));
		return -1;
	}
	c->client_fd = client_fd;

	return 0;
}

#ifdef HAVE_MARIADB_OPT_SOCKET_CALLBACK
/** Called by the client library when it is about to close, or has just created, a socket
 *
 * The handle is still valid when MARIADB_SOCKET_CLOSING arrives, so this is the one
 * point at which the event can be removed without racing the number being reused.
 * Only the closing notification is of interest; the new socket is picked up by
 * sql_mysql_fd_track() on return from the call that created it.
 */
static void _sql_socket_event(void *uctx, my_socket handle, enum enum_mariadb_socket_event event)
{
	rlm_sql_mysql_conn_t	*c = talloc_get_type_abort(uctx, rlm_sql_mysql_conn_t);

	if (event != MARIADB_SOCKET_CLOSING) return;
	if (handle != c->client_fd) return;

	sql_mysql_fd_release(c, c->conn->el);
}
#endif

/** Callback for I/O events in response to mysql_real_connect_start()
 */
static void _sql_connect_io_notify(fr_event_list_t *el, UNUSED int fd, UNUSED int flags, void *uctx)
{
	rlm_sql_mysql_conn_t	*c = talloc_get_type_abort(uctx, rlm_sql_mysql_conn_t);
	char const		*log_prefix = c->conn->name;

	if (c->status == 0) goto connected;
	c->status = mysql_real_connect_cont(&c->sock, &c->db, c->status);

	/*
	 *    The library may have closed the socket we were waiting on and moved
	 *    to the next address, so re-check before doing anything with it.
	 */
	if (unlikely(sql_mysql_fd_track(c, el) < 0)) {
		connection_signal_reconnect(c->conn, CONNECTION_FAILED);
		return;
	}

	/*
	 *	If status is not zero, we're still waiting for something.
	 *	The event will be fired again when that happens.
	 */
	if (c->status != 0) {
		if (unlikely(c->fd < 0)) {
			ERROR("MySQL is waiting on a socket it has already closed");
			connection_signal_reconnect(c->conn, CONNECTION_FAILED);
			return;
		}
		(void) fr_event_fd_insert(c, NULL, c->conn->el, c->fd,
				          c->status & MYSQL_WAIT_READ ? _sql_connect_io_notify : NULL,
					  c->status & MYSQL_WAIT_WRITE ? _sql_connect_io_notify : NULL, NULL, c);
		return;
	}

connected:
	/*
	 *	Pause any notifications until we're actually ready
	 *	to operate on the connection.
	 *
	 *    Deleting by fd is safe here only because the fd is ours: see
	 *    sql_mysql_fd_track().
	 */
	if (c->fd >= 0) fr_event_fd_delete(el, c->fd, FR_EVENT_FILTER_IO);

	if (!c->sock) {
		ERROR("MySQL error: %s", mysql_error(&c->db));
		connection_signal_reconnect(c->conn, CONNECTION_FAILED);
		return;
	}

	DEBUG2("Connected to database on %s, server version %s, protocol version %u",
	       mysql_get_host_info(c->sock),
	       mysql_get_server_info(c->sock), mysql_get_proto_info(c->sock));

	connection_signal_connected(c->conn);
}

static void _sql_connect_query_run(connection_t *conn, UNUSED connection_state_t prev,
				   UNUSED connection_state_t state, void *uctx)
{
	rlm_sql_t const		*sql = talloc_get_type_abort_const(uctx, rlm_sql_t);
	rlm_sql_mysql_conn_t	*sql_conn = talloc_get_type_abort(conn->h, rlm_sql_mysql_conn_t);
	char const		*log_prefix = conn->name;
	int			ret;
	MYSQL_RES		*result;

	DEBUG2("Executing \"%s\"", sql->config.connect_query);

	ret = mysql_real_query(sql_conn->sock, sql->config.connect_query, strlen(sql->config.connect_query));
	if (ret != 0) {
		char const *info;
		ERROR("Failed running \"open_query\"");
		info = mysql_info(sql_conn->sock);
		if (info) ERROR("%s", info);
		connection_signal_reconnect(conn, CONNECTION_FAILED);
		return;
	}

	/*
	 *	These queries should not return any results - but let's be safe
	 */
	result = mysql_store_result(sql_conn->sock);
	if (result) mysql_free_result(result);
	while ((mysql_next_result(sql_conn->sock) == 0) &&
	       (result = mysql_store_result(sql_conn->sock))) {
		mysql_free_result(result);
	}
}

CC_NO_UBSAN(function) /* UBSAN: false positive - public vs private connection_t trips --fsanitize=function*/
static connection_state_t _sql_connection_init(void **h, connection_t *conn, void *uctx)
{
	rlm_sql_t const		*sql = talloc_get_type_abort_const(uctx, rlm_sql_t);
	rlm_sql_mysql_t const	*inst = talloc_get_type_abort(sql->driver_submodule->data, rlm_sql_mysql_t);
	char const		*log_prefix = conn->name;
	rlm_sql_mysql_conn_t	*c;
	rlm_sql_config_t const	*config = &sql->config;

	unsigned long		sql_flags;

	MEM(c = talloc_zero(conn, rlm_sql_mysql_conn_t));
	c->conn = conn;
	c->fd = -1;
	c->client_fd = -1;

	DEBUG("Starting connect to MySQL server");

	mysql_init(&c->db);

#ifdef HAVE_MARIADB_OPT_SOCKET_CALLBACK
	/*
	 *    Get notifications when the library is going to close a socket.
	 */
	mysql_optionsv(&c->db, MARIADB_OPT_SOCKET_CALLBACK, (void *)_sql_socket_event, (void *)c);
#endif

	/*
	 *	If any of the TLS options are set, configure TLS
	 *
	 *	According to MySQL docs this function always returns 0, so we won't
	 *	know if ssl setup succeeded until mysql_real_connect is called below.
	 */
	if (inst->tls_ca_file || inst->tls_ca_path ||
	    inst->tls_certificate_file || inst->tls_private_key_file) {
		mysql_ssl_set(&(c->db), inst->tls_private_key_file, inst->tls_certificate_file,
			      inst->tls_ca_file, inst->tls_ca_path, inst->tls_cipher);
	}

	if (inst->tls_required || inst->tls_check_cert || inst->tls_check_cert_cn) {
		unsigned int	ssl_mode = true;
		/**
		 * For MariaDB, It should be true as can be seen in
		 * https://github.com/MariaDB/server/blob/mariadb-5.5.68/sql-common/client.c#L4338
		 */
		mysql_optionsv(&(c->db), MYSQL_OPT_SSL_VERIFY_SERVER_CERT, &ssl_mode);
	}

	if (inst->tls_crl_file) mysql_optionsv(&(c->db), MYSQL_OPT_SSL_CRL, inst->tls_crl_file);
	if (inst->tls_crl_path) mysql_optionsv(&(c->db), MYSQL_OPT_SSL_CRLPATH, inst->tls_crl_path);

	mysql_optionsv(&(c->db), MYSQL_READ_DEFAULT_GROUP, "freeradius");

	if (inst->character_set) mysql_optionsv(&(c->db), MYSQL_SET_CHARSET_NAME, inst->character_set);

	sql_flags = CLIENT_MULTI_RESULTS | CLIENT_FOUND_ROWS;

#ifdef CLIENT_MULTI_STATEMENTS
	sql_flags |= CLIENT_MULTI_STATEMENTS;
#endif

 	mysql_optionsv(&c->db, MYSQL_OPT_NONBLOCK, 0);

	c->status = mysql_real_connect_start(&c->sock, &c->db,
					     config->sql_server,
					     config->sql_login,
					     config->sql_password,
					     config->sql_db,
					     config->sql_port, NULL, sql_flags);

	if ((mysql_get_socket(&c->db) < 0) || (sql_mysql_fd_track(c, NULL) < 0)) {
		ERROR("Could't connect to MySQL server %s@%s:%s", config->sql_login,
		      config->sql_server, config->sql_db);
		ERROR("MySQL error: %s", mysql_error(&c->db));
	error:
		talloc_free(c);
		return CONNECTION_STATE_FAILED;
	}

	if (c->status == 0) {
		DEBUG2("Connected to database '%s' on %s, server version %s, protocol version %u",
		       config->sql_db, mysql_get_host_info(c->sock),
		       mysql_get_server_info(c->sock), mysql_get_proto_info(c->sock));
		goto finish;
	}

	if (fr_event_fd_insert(c, NULL, c->conn->el, c->fd,
			       c->status & MYSQL_WAIT_READ ? _sql_connect_io_notify : NULL,
			       c->status & MYSQL_WAIT_WRITE ? _sql_connect_io_notify : NULL, NULL, c) != 0) goto error;

	DEBUG2("Connecting to database '%s' on %s:%" PRIu16 ", fd %d",
	       config->sql_db, config->sql_server, config->sql_port, c->fd);

finish:
	*h = c;

	if (config->connect_query) connection_add_watch_post(conn, CONNECTION_STATE_CONNECTED,
							     _sql_connect_query_run, true, sql);

	return c->status == 0 ? CONNECTION_STATE_CONNECTED : CONNECTION_STATE_CONNECTING;
}

static void _sql_connection_close(fr_event_list_t *el, void *h, UNUSED void *uctx)
{
	rlm_sql_mysql_conn_t	*c = talloc_get_type_abort(h, rlm_sql_mysql_conn_t);

	/*
	 *    Clean up event and our fd before closing.
	 */
	sql_mysql_fd_release(c, el);

	/*
	 *	Statements have to be closed before the connection they belong to.
	 */
	if (c->stmt && !c->stmt_cached) {
		if (c->stmt->stmt) mysql_stmt_close(c->stmt->stmt);
		TALLOC_FREE(c->stmt);
	}
	if (c->meta) mysql_free_result(c->meta);
	if (c->stmts) {
		rlm_sql_mysql_stmt_t *stmt;

		while ((stmt = fr_dlist_pop_head(&c->stmt_lru))) {
			if (stmt->stmt) mysql_stmt_close(stmt->stmt);
			fr_rb_remove_by_inline_node(c->stmts, &stmt->node);
			talloc_free(stmt);
		}
	}

	mysql_close(&c->db);
	c->query_ctx = NULL;
	talloc_free(h);
}

/** Analyse the last error that occurred on the socket, and determine an action
 *
 * @param server Socket from which to extract the server error. May be NULL.
 * @param client_errno Error from the client.
 * @return an action for #rlm_sql_t to take.
 */
static sql_rcode_t sql_check_error(MYSQL *server, int client_errno)
{
	int sql_errno = 0;

	/*
	 *	The client and server error numbers are in the
	 *	same numberspace.
	 */
	if (server) sql_errno = mysql_errno(server);
	if ((sql_errno == 0) && (client_errno != 0)) sql_errno = client_errno;

	if (sql_errno > 0) switch (sql_errno) {
	case CR_SERVER_GONE_ERROR:
	case CR_SERVER_LOST:
		return RLM_SQL_RECONNECT;

	case CR_OUT_OF_MEMORY:
	case CR_COMMANDS_OUT_OF_SYNC:
	case CR_UNKNOWN_ERROR:
	default:
		return RLM_SQL_ERROR;

	/*
	 *	Constraints errors that signify a duplicate, or that we might
	 *	want to try an alternative query.
	 *
	 *	Error constants not found in the 3.23/4.0/4.1 manual page
	 *	are checked for.
	 *	Other error constants should always be available.
	 */
	case ER_DUP_UNIQUE:			/* Can't write, because of unique constraint, to table '%s'. */
	case ER_DUP_KEY:			/* Can't write; duplicate key in table '%s' */

	case ER_DUP_ENTRY:			/* Duplicate entry '%s' for key %d. */
	case ER_NO_REFERENCED_ROW:		/* Cannot add or update a child row: a foreign key constraint fails */
	case ER_ROW_IS_REFERENCED:		/* Cannot delete or update a parent row: a foreign key constraint fails */
#ifdef ER_FOREIGN_DUPLICATE_KEY
	case ER_FOREIGN_DUPLICATE_KEY: 		/* Upholding foreign key constraints for table '%s', entry '%s', key %d would lead to a duplicate entry. */
#endif
#ifdef ER_FOREIGN_DUPLICATE_KEY_WITH_CHILD_INFO
	case ER_FOREIGN_DUPLICATE_KEY_WITH_CHILD_INFO:	/* Foreign key constraint for table '%s', record '%s' would lead to a duplicate entry in table '%s', key '%s' */
#endif
#ifdef ER_FOREIGN_DUPLICATE_KEY_WITHOUT_CHILD_INFO
	case ER_FOREIGN_DUPLICATE_KEY_WITHOUT_CHILD_INFO:	/* Foreign key constraint for table '%s', record '%s' would lead to a duplicate entry in a child table */
#endif
#ifdef ER_DUP_ENTRY_WITH_KEY_NAME
	case ER_DUP_ENTRY_WITH_KEY_NAME:	/* Duplicate entry '%s' for key '%s' */
#endif
#ifdef ER_NO_REFERENCED_ROW_2
	case ER_NO_REFERENCED_ROW_2:
#endif
#ifdef ER_ROW_IS_REFERENCED_2
	case ER_ROW_IS_REFERENCED_2:
#endif
		return RLM_SQL_ALT_QUERY;

	/*
	 *	Constraints errors that signify an invalid query
	 *	that can never succeed.
	 */
	case ER_BAD_NULL_ERROR:			/* Column '%s' cannot be null */
	case ER_NON_UNIQ_ERROR:			/* Column '%s' in %s is ambiguous */
		return RLM_SQL_QUERY_INVALID;

	/*
	 *	Constraints errors that signify no data returned.
	 *
	 *	This is considered OK as the caller may look for the next result set.
	 */
	case ER_SP_FETCH_NO_DATA:
		return RLM_SQL_OK;

	}

	return RLM_SQL_OK;
}

static sql_rcode_t sql_store_result(rlm_sql_mysql_conn_t *conn, UNUSED rlm_sql_config_t const *config)
{
	sql_rcode_t rcode;
	int ret;

retry_store_result:
	conn->result = mysql_store_result(conn->sock);
	if (!conn->result) {
		rcode = sql_check_error(conn->sock, 0);
		if (rcode != RLM_SQL_OK) return rcode;
		ret = mysql_next_result(conn->sock);
		if (ret == 0) {
			/* there are more results */
			goto retry_store_result;
		} else if (ret > 0) return sql_check_error(NULL, ret);
		/* ret == -1 signals no more results */
	}
	return RLM_SQL_OK;
}

static int sql_num_rows(fr_sql_query_t *query_ctx, UNUSED rlm_sql_config_t const *config)
{
	rlm_sql_mysql_conn_t *conn = talloc_get_type_abort(query_ctx->tconn->conn->h, rlm_sql_mysql_conn_t);

	if (conn->stmt) return conn->num_fields ? mysql_stmt_num_rows(conn->stmt->stmt) : 0;

	if (conn->result) return mysql_num_rows(conn->result);

	return 0;
}

static sql_rcode_t sql_fields(char const **out[], fr_sql_query_t *query_ctx, UNUSED rlm_sql_config_t const *config)
{
	rlm_sql_mysql_conn_t *conn = talloc_get_type_abort(query_ctx->tconn->conn->h, rlm_sql_mysql_conn_t);

	unsigned int	fields, i;
	MYSQL_FIELD	*field_info;
	char const	**names;

	if (conn->stmt) {
		fields = conn->num_fields;
		if (fields == 0) return RLM_SQL_ERROR;

		if (!conn->meta) conn->meta = mysql_stmt_result_metadata(conn->stmt->stmt);
		if (!conn->meta) return RLM_SQL_ERROR;

		field_info = mysql_fetch_fields(conn->meta);
		goto names;
	}

	/*
	 *	Use our internal function to abstract out the API call.
	 *	Different versions of SQL use different functions,
	 *	and some don't like NULL pointers.
	 */
	fields = mysql_field_count(conn->sock);
	if (fields == 0) return RLM_SQL_ERROR;

	/*
	 *	https://bugs.mysql.com/bug.php?id=32318
	 * 	Hints that we don't have to free field_info.
	 */
	field_info = mysql_fetch_fields(conn->result);
names:
	if (!field_info) return RLM_SQL_ERROR;

	MEM(names = talloc_array(query_ctx, char const *, fields));

	for (i = 0; i < fields; i++) names[i] = field_info[i].name;
	*out = names;

	return RLM_SQL_OK;
}

static unlang_action_t sql_fetch_row(unlang_result_t *p_result, UNUSED request_t *request, void *uctx)
{
	fr_sql_query_t		*query_ctx = talloc_get_type_abort(uctx, fr_sql_query_t);
	rlm_sql_mysql_conn_t	*conn = talloc_get_type_abort(query_ctx->tconn->conn->h, rlm_sql_mysql_conn_t);
	MYSQL_ROW		row;
	int			ret;
	unsigned int		num_fields, i;
	unsigned long		*field_lens;

	/*
	 *	Rows of a prepared statement.  The columns are bound with no
	 *	buffers, which tells us how long each value is, and then each
	 *	one is fetched as a string into a buffer of the right size.
	 */
	if (conn->stmt) {
		MYSQL_STMT *stmt = conn->stmt->stmt;

		TALLOC_FREE(query_ctx->row);

		if (!conn->num_fields || !conn->lengths) {
			query_ctx->rcode = RLM_SQL_NO_MORE_ROWS;
			RETURN_UNLANG_OK;
		}

		ret = mysql_stmt_fetch(stmt);
		if (ret == MYSQL_NO_DATA) {
			query_ctx->rcode = RLM_SQL_NO_MORE_ROWS;
			RETURN_UNLANG_OK;
		}
		if (ret == 1) {
			query_ctx->rcode = sql_check_error(conn->sock, mysql_stmt_errno(stmt));
			if (query_ctx->rcode == RLM_SQL_OK) query_ctx->rcode = RLM_SQL_ERROR;
			RETURN_UNLANG_FAIL;
		}

		MEM(query_ctx->row = talloc_zero_array(query_ctx, char *, conn->num_fields + 1));
		for (i = 0; i < conn->num_fields; i++) {
			MYSQL_BIND	bind;
			unsigned long	len = conn->lengths[i];

			if (conn->nulls[i]) continue;

			MEM(query_ctx->row[i] = talloc_zero_array(query_ctx->row, char, len + 1));
			talloc_set_type(query_ctx->row[i], char);
			if (len == 0) continue;

			memset(&bind, 0, sizeof(bind));
			bind.buffer_type = MYSQL_TYPE_STRING;
			bind.buffer = query_ctx->row[i];
			bind.buffer_length = len + 1;
			bind.length = &len;

			if (mysql_stmt_fetch_column(stmt, &bind, i, 0) != 0) {
				query_ctx->rcode = RLM_SQL_ERROR;
				RETURN_UNLANG_FAIL;
			}
		}

		query_ctx->rcode = RLM_SQL_OK;
		RETURN_UNLANG_OK;
	}

	/*
	 *  Check pointer before de-referencing it.
	 *  Lack of conn->result is either an error, or no result returned.
	 */
	if (!conn->result) {
		query_ctx->rcode = sql_check_error(conn->sock, 0);
		if (query_ctx->rcode == RLM_SQL_OK) {
			query_ctx->rcode = RLM_SQL_NO_MORE_ROWS;
			RETURN_UNLANG_OK;
		}
		RETURN_UNLANG_FAIL;
	}

	TALLOC_FREE(query_ctx->row);		/* Clear previous row set */

retry_fetch_row:
	row = mysql_fetch_row(conn->result);
	if (!row) {
		query_ctx->rcode = sql_check_error(conn->sock, 0);
		if (query_ctx->rcode != RLM_SQL_OK) RETURN_UNLANG_FAIL;

		mysql_free_result(conn->result);
		conn->result = NULL;

		ret = mysql_next_result(conn->sock);
		if (ret == 0) {
			/* there are more results */
			if ((sql_store_result(conn, &query_ctx->inst->config) == 0) && (conn->result != NULL)) {
				goto retry_fetch_row;
			}
		} else if (ret > 0) {
			query_ctx->rcode = sql_check_error(NULL, ret);
			if (query_ctx->rcode == RLM_SQL_OK) RETURN_UNLANG_OK;
			RETURN_UNLANG_FAIL;
		}
		/* If ret is -1 then there are no more rows */

		query_ctx->rcode = RLM_SQL_NO_MORE_ROWS;
		RETURN_UNLANG_OK;
	}

	num_fields = mysql_field_count(conn->sock);
	if (!num_fields) {
		query_ctx->rcode = RLM_SQL_NO_MORE_ROWS;
		RETURN_UNLANG_OK;
	}

 	field_lens = mysql_fetch_lengths(conn->result);

	MEM(query_ctx->row = talloc_zero_array(query_ctx, char *, num_fields + 1));
	for (i = 0; i < num_fields; i++) {
		if (!row[i]) continue;
		MEM(query_ctx->row[i] = talloc_bstrndup(query_ctx->row, row[i], field_lens[i]));
	}

	query_ctx->rcode = RLM_SQL_OK;
	RETURN_UNLANG_OK;
}

static sql_rcode_t sql_free_result(fr_sql_query_t *query_ctx, UNUSED rlm_sql_config_t const *config)
{
	rlm_sql_mysql_conn_t *conn = talloc_get_type_abort(query_ctx->tconn->conn->h, rlm_sql_mysql_conn_t);

	if (conn->result) {
		mysql_free_result(conn->result);
		conn->result = NULL;
	}
	if (conn->meta) {
		mysql_free_result(conn->meta);
		conn->meta = NULL;
	}
	TALLOC_FREE(conn->lengths);
	TALLOC_FREE(conn->nulls);
	TALLOC_FREE(query_ctx->row);

	return RLM_SQL_OK;
}

/** Retrieves any warnings associated with the last query
 *
 * MySQL stores a limited number of warnings associated with the last query
 * executed. These can be very useful in diagnosing issues, or in some cases
 * working around bugs in MySQL which causes it to return the wrong error.
 *
 * @note Caller should free any memory allocated in ctx (talloc_free_children()).
 *
 * @param ctx to allocate temporary error buffers in.
 * @param out Array of sql_log_entrys to fill.
 * @param outlen Length of out array.
 * @param conn MySQL connection the query was run on.
 * @return
 *	- Number of errors written to the #sql_log_entry_t array.
 *	- -1 on failure.
 */
static ssize_t sql_warnings(TALLOC_CTX *ctx, sql_log_entry_t out[], size_t outlen,
			   rlm_sql_mysql_conn_t *conn)
{
	MYSQL_RES		*result;
	MYSQL_ROW		row;
	unsigned int		num_fields;
	size_t			i = 0;
	char const		*log_prefix = conn->conn->name;

	if (outlen == 0) return 0;

	/*
	 *	Retrieve any warnings associated with the previous query
	 *	that were left lingering on the server.
	 */
	if (mysql_query(conn->sock, "SHOW WARNINGS") != 0) return -1;
	result = mysql_store_result(conn->sock);
	if (!result) return -1;

	/*
	 *	Fields should be [0] = Level, [1] = Code, [2] = Message
	 */
	num_fields = mysql_field_count(conn->sock);
	if (num_fields < 3) {
		WARN("Failed retrieving warnings, expected 3 fields got %u", num_fields);
		mysql_free_result(result);

		return -1;
	}

	while ((row = mysql_fetch_row(result))) {
		char *msg = NULL;
		fr_log_type_t type;

		/*
		 *	Translate the MySQL log level into our internal
		 *	log levels, so they get colourised correctly.
		 */
		if (strcasecmp(row[0], "warning") == 0)	type = L_WARN;
		else if (strcasecmp(row[0], "note") == 0) type = L_DBG;
		else type = L_ERR;

		msg = talloc_typed_asprintf(ctx, "%s: %s", row[1], row[2]);
		out[i].type = type;
		out[i].msg = msg;
		if (++i == outlen) break;
	}

	mysql_free_result(result);

	return i;
}

/** Retrieves any errors associated with the query context
 *
 * @note Caller should free any memory allocated in ctx (talloc_free_children()).
 *
 * @param ctx to allocate temporary error buffers in.
 * @param out Array of sql_log_entrys to fill.
 * @param outlen Length of out array.
 * @param query_ctx Query context to retrieve error for.
 * @return number of errors written to the #sql_log_entry_t array.
 */
static size_t sql_error(TALLOC_CTX *ctx, sql_log_entry_t out[], size_t outlen,
			fr_sql_query_t *query_ctx)
{
	rlm_sql_mysql_t const	*inst = talloc_get_type_abort_const(query_ctx->inst->driver_submodule->data, rlm_sql_mysql_t);
	rlm_sql_mysql_conn_t	*conn;
	char const		*error;
	size_t			i = 0;
	char const		*log_prefix;

	if (!query_ctx->tconn) return 0;
	conn = talloc_get_type_abort(query_ctx->tconn->conn->h, rlm_sql_mysql_conn_t);
	log_prefix = conn->conn->name;

	fr_assert(outlen > 0);

	error = mysql_error(conn->sock);

	/*
	 *	Grab the error now in case it gets cleared on the next operation.
	 */
	if (error && (error[0] != '\0')) {
		error = talloc_typed_asprintf(ctx, "ERROR %u (%s): %s", mysql_errno(conn->sock), error,
					      mysql_sqlstate(conn->sock));

	/*
	 *	Some errors are only recorded on the prepared statement.
	 */
	} else if (conn->stmt && conn->stmt->stmt && mysql_stmt_errno(conn->stmt->stmt)) {
		error = talloc_typed_asprintf(ctx, "ERROR %u (%s): %s", mysql_stmt_errno(conn->stmt->stmt),
					      mysql_stmt_error(conn->stmt->stmt),
					      mysql_stmt_sqlstate(conn->stmt->stmt));
	} else {
		error = NULL;
	}

	/*
	 *	Don't attempt to get errors from the server, if the last error
	 *	was that the server was unavailable.
	 */
	if ((outlen > 1) && (sql_check_error(conn->sock, 0) != RLM_SQL_RECONNECT)) {
		ssize_t ret;
		unsigned int msgs;

		switch (inst->warnings) {
		case SERVER_WARNINGS_AUTO:
			/*
			 *	Check to see if any warnings can be retrieved from the server.
			 */
			msgs = mysql_warning_count(conn->sock);
			if (msgs == 0) {
				DEBUG3("No additional diagnostic info on server");
				break;
			}

		FALL_THROUGH;
		case SERVER_WARNINGS_YES:
			ret = sql_warnings(ctx, out, outlen - 1, conn);
			if (ret > 0) i += ret;
			break;

		case SERVER_WARNINGS_NO:
			break;

		default:
			fr_assert(0);
		}
	}

	if (error) {
		out[i].type = L_ERR;
		out[i].msg = error;
		i++;
	}

	return i;
}

/** Finish query
 *
 * As a single SQL statement may return multiple results
 * sets, (for example stored procedures) it is necessary to check
 * whether more results exist and process them in turn if so.
 *
 */
static sql_rcode_t sql_finish_query(fr_sql_query_t *query_ctx, rlm_sql_config_t const *config)
{
	rlm_sql_mysql_conn_t	*conn;
	int			ret;
	MYSQL_RES		*result;

	/*
	 *	If the query is not in a state which would return results, then do nothing.
	 */
	if (query_ctx->treq && !(query_ctx->treq->state &
	    (TRUNK_REQUEST_STATE_SENT | TRUNK_REQUEST_STATE_REAPABLE | TRUNK_REQUEST_STATE_COMPLETE))) return RLM_SQL_OK;

	/*
	 *	If the connection doesn't exist there's nothing to do
	 */
	if (!query_ctx->tconn || !query_ctx->tconn->conn || !query_ctx->tconn->conn->h) return RLM_SQL_ERROR;

	conn = talloc_get_type_abort(query_ctx->tconn->conn->h, rlm_sql_mysql_conn_t);

	/*
	 *	If the connection is not active, then all that we can do is free any stored results
	 */
	if (query_ctx->tconn->conn->state != CONNECTION_STATE_CONNECTED) {
		sql_free_result(query_ctx, config);
		return RLM_SQL_OK;
	}

	/*
	 *	The query was run as a prepared statement.  Discard whatever
	 *	is left of its results, so that the statement and the
	 *	connection can be used again.
	 */
	if (conn->stmt) {
		rlm_sql_mysql_stmt_t *stmt = conn->stmt;

		sql_free_result(query_ctx, config);

		if (stmt->stmt) {
			(void) mysql_stmt_free_result(stmt->stmt);
			while (mysql_stmt_more_results(stmt->stmt) && (mysql_stmt_next_result(stmt->stmt) == 0)) {
				(void) mysql_stmt_free_result(stmt->stmt);
			}
		}

		if (!conn->stmt_cached) {
			if (stmt->stmt) mysql_stmt_close(stmt->stmt);
			talloc_free(stmt);
		}
		conn->stmt = NULL;
		conn->stmt_cached = false;
		conn->num_fields = 0;
		conn->op = SQL_MYSQL_OP_NONE;

		return RLM_SQL_OK;
	}

	/*
	 *	If there's no result associated with the
	 *	connection handle, assume the first result in the
	 *	result set hasn't been retrieved.
	 *
	 *	MySQL docs says there's no performance penalty for
	 *	calling mysql_store_result for queries which don't
	 *	return results.
	 */
	if (conn->result == NULL) {
		result = mysql_store_result(conn->sock);
		if (result) mysql_free_result(result);
	/*
	 *	...otherwise call sql_free_result to free an
	 *	already stored result.
	 */
	} else {
		sql_free_result(query_ctx, config);	/* sql_free_result sets conn->result to NULL */
	}

	/*
	 *	Drain any other results associated with the handle
	 *
	 *	mysql_next_result advances the result cursor so that
	 *	the next call to mysql_store_result will retrieve
	 *	the next result from the server.
	 *
	 *	Unfortunately this really does appear to be the
	 *	only way to return the handle to a consistent state.
	 */
	while (((ret = mysql_next_result(conn->sock)) == 0) &&
	       (result = mysql_store_result(conn->sock))) {
		mysql_free_result(result);
	}
	if (ret > 0) return sql_check_error(NULL, ret);

	return RLM_SQL_OK;
}

static int sql_affected_rows(fr_sql_query_t *query_ctx, UNUSED rlm_sql_config_t const *config)
{
	rlm_sql_mysql_conn_t *conn = talloc_get_type_abort(query_ctx->tconn->conn->h, rlm_sql_mysql_conn_t);

	if (conn->stmt && conn->stmt->stmt) return mysql_stmt_affected_rows(conn->stmt->stmt);

	return mysql_affected_rows(conn->sock);
}

static int sql_escape_func(fr_value_box_t *vb, void *arg)
{
	rlm_sql_mysql_esc_ctx_t	*esc_ctx = talloc_get_type_abort(arg, rlm_sql_mysql_esc_ctx_t);
	char			*out;
	size_t			inlen = vb->vb_length;
	unsigned long		real_len;

	if (!esc_ctx->ready) {
		fr_strerror_const("Connection flags not available for escaping");
		return -1;
	}

	/* Prevent integer overflow on (inlen * 2 + 1) */
	if (inlen > (SIZE_MAX - 1) / 2) {
		fr_strerror_const("Input too large to escape");
		return -1;
	}

	MEM(out = talloc_array(vb, char, inlen * 2 + 1));
	real_len = mysql_real_escape_string(&esc_ctx->db, out, vb->vb_strvalue, inlen);

	if ((size_t)real_len + 1 < inlen * 2 + 1) MEM(out = talloc_realloc(vb, out, char, real_len + 1));
	fr_value_box_strdup_shallow_replace(vb, out, real_len);

	return 0;
}

SQL_TRUNK_CONNECTION_ALLOC

#undef LOG_PREFIX
#define LOG_PREFIX "rlm_sql_mysql"

TRUNK_NOTIFY_FUNC(sql_trunk_connection_notify, rlm_sql_mysql_conn_t)

#undef LOG_PREFIX
#define LOG_PREFIX log_prefix

static int8_t sql_stmt_cmp(void const *one, void const *two)
{
	rlm_sql_mysql_stmt_t const *a = one, *b = two;

	return CMP(strcmp(a->query, b->query), 0);
}

/** How many parameters a query has
 *
 */
static inline unsigned int sql_num_params(fr_sql_query_t const *query_ctx)
{
	return query_ctx->params ? (unsigned int) talloc_array_length(query_ctx->params) : 0;
}

/** Close a statement which isn't in the connection's tree
 *
 */
static void sql_stmt_free(rlm_sql_mysql_stmt_t *stmt)
{
	if (stmt->stmt) mysql_stmt_close(stmt->stmt);
	talloc_free(stmt);
}

/** Allocate the statement for a query, which the server will be asked to prepare
 *
 * It's added to the connection's tree when it has been prepared.
 */
static rlm_sql_mysql_stmt_t *sql_stmt_alloc(rlm_sql_mysql_conn_t *c, fr_sql_query_t *query_ctx)
{
	rlm_sql_mysql_stmt_t *stmt;

	MEM(stmt = talloc_zero(c, rlm_sql_mysql_stmt_t));
	MEM(stmt->query = talloc_bstrndup(stmt, query_ctx->query->vb_strvalue, query_ctx->query->vb_length));
	stmt->len = query_ctx->query->vb_length;
	stmt->stmt = mysql_stmt_init(c->sock);
	if (!stmt->stmt) {
		talloc_free(stmt);
		return NULL;
	}

	return stmt;
}

/** Bind the parameters of a query to its statement
 *
 * The parameters are all sent as strings.  They outlive the query, so the statement can point
 * to them.
 *
 * @return
 *	- 0 on success.
 *	- -1 on failure.
 */
static int sql_stmt_bind(rlm_sql_mysql_conn_t *c, fr_sql_query_t *query_ctx)
{
	unsigned int	i, num = sql_num_params(query_ctx);
	MYSQL_BIND	*bind;
	int		ret;

	if (mysql_stmt_param_count(c->stmt->stmt) != num) {
		fr_strerror_printf("Statement has %lu placeholders, but the query has %u parameters",
				   mysql_stmt_param_count(c->stmt->stmt), num);
		return -1;
	}
	if (!num) return 0;

	MEM(bind = talloc_zero_array(NULL, MYSQL_BIND, num));
	for (i = 0; i < num; i++) {
		bind[i].buffer_type = MYSQL_TYPE_STRING;
		bind[i].buffer = UNCONST(char *, query_ctx->params[i]);
		bind[i].buffer_length = talloc_strlen(query_ctx->params[i]);
	}
	ret = mysql_stmt_bind_param(c->stmt->stmt, bind) ? -1 : 0;
	talloc_free(bind);

	return ret;
}

/** Run, or carry on running, the current query
 *
 * Every query is run as a prepared statement.  The first time a statement is seen on a
 * connection, the server is asked to prepare it, and the statement is run when it has.  After
 * that the server is only sent the values, and neither parses nor plans the statement again.
 *
 * A few administrative commands can't be prepared.  If one of those has no values in it, it's
 * sent as text.
 *
 * @param[in] c		connection the query is running on.
 * @param[in] query_ctx	the query.
 * @param[in] cont	the connection is ready for the operation it was waiting on to continue.
 * @param[out] err	non-zero if the query failed.
 * @return zero if the query has finished, otherwise what the connection is waiting for.
 */
static int sql_query_run(rlm_sql_mysql_conn_t *c, fr_sql_query_t *query_ctx, bool cont, int *err)
{
	request_t	*request = query_ctx->request;
	char const	*log_prefix = c->conn->name;

	*err = 0;

	for (;;) switch (c->op) {
	case SQL_MYSQL_OP_PREPARE:
		if (cont) {
			c->status = mysql_stmt_prepare_cont(err, c->stmt->stmt, c->status);
		} else {
			c->status = mysql_stmt_prepare_start(err, c->stmt->stmt, c->stmt->query, c->stmt->len);
		}
		if (c->status) return c->status;
		cont = false;

		if (*err) {
			if ((mysql_stmt_errno(c->stmt->stmt) != ER_UNSUPPORTED_PS) || sql_num_params(query_ctx)) return 0;

			ROPTIONAL(RDEBUG3, DEBUG3, "Query can't be prepared, running it as text");
			sql_stmt_free(c->stmt);
			c->stmt = NULL;
			c->op = SQL_MYSQL_OP_TEXT;
			*err = 0;
			continue;
		}

		if (fr_rb_num_elements(c->stmts) >= SQL_MYSQL_STMT_MAX) {
			rlm_sql_mysql_stmt_t *old = fr_dlist_pop_tail(&c->stmt_lru);

			fr_assert(old);
			fr_rb_remove_by_inline_node(c->stmts, &old->node);
			sql_stmt_free(old);
		}
		if (fr_rb_insert(c->stmts, c->stmt) == 0) {
			fr_dlist_insert_head(&c->stmt_lru, c->stmt);
			c->stmt_cached = true;
		}

		if (sql_stmt_bind(c, query_ctx) < 0) {
			ROPTIONAL(RPERROR, PERROR, "Failed binding parameters");
			*err = 1;
			return 0;
		}
		c->op = SQL_MYSQL_OP_EXECUTE;
		continue;

	case SQL_MYSQL_OP_EXECUTE:
		if (cont) {
			c->status = mysql_stmt_execute_cont(err, c->stmt->stmt, c->status);
		} else {
			c->status = mysql_stmt_execute_start(err, c->stmt->stmt);
		}
		if (c->status) return c->status;
		cont = false;

		if (*err) {
			unsigned int sql_errno = mysql_stmt_errno(c->stmt->stmt);

			/*
			 *	The server can lose a statement we prepared, or refuse to
			 *	run it because a table it uses was altered.  Forget the
			 *	statement, and prepare it again, once.
			 */
			if (((sql_errno != ER_UNKNOWN_STMT_HANDLER) && (sql_errno != ER_NEED_REPREPARE)) ||
			    c->reprepared) return 0;

			ROPTIONAL(RDEBUG2, DEBUG2, "Server rejected prepared query, preparing it again");
			if (c->stmt_cached) {
				fr_rb_remove_by_inline_node(c->stmts, &c->stmt->node);
				fr_dlist_remove(&c->stmt_lru, c->stmt);
				c->stmt_cached = false;
			}
			sql_stmt_free(c->stmt);

			c->reprepared = true;
			c->stmt = sql_stmt_alloc(c, query_ctx);
			if (!c->stmt) return 0;		/* err is still set */

			*err = 0;
			c->op = SQL_MYSQL_OP_PREPARE;
			continue;
		}

		c->num_fields = mysql_stmt_field_count(c->stmt->stmt);
		c->op = SQL_MYSQL_OP_NONE;
		return 0;

	case SQL_MYSQL_OP_TEXT:
		if (cont) {
			c->status = mysql_real_query_cont(err, c->sock, c->status);
		} else {
			c->status = mysql_real_query_start(err, c->sock, query_ctx->query->vb_strvalue,
							   query_ctx->query->vb_length);
		}
		if (c->status) return c->status;

		c->op = SQL_MYSQL_OP_NONE;
		return 0;

	default:
		fr_assert(0);
		*err = 1;
		return 0;
	}
}

/** Start running a query
 *
 * @return zero if the query has finished, otherwise what the connection is waiting for.
 */
static int sql_query_start(rlm_sql_mysql_conn_t *c, fr_sql_query_t *query_ctx, int *err)
{
	request_t		*request = query_ctx->request;
	char const		*log_prefix = c->conn->name;
	rlm_sql_mysql_stmt_t	*stmt = NULL;

	if (!c->stmts) {
		MEM(c->stmts = fr_rb_inline_talloc_alloc(c, rlm_sql_mysql_stmt_t, node, sql_stmt_cmp, NULL));
		fr_dlist_talloc_init(&c->stmt_lru, rlm_sql_mysql_stmt_t, entry);
	}

	/*
	 *	A query which failed before it was finished.
	 */
	if (c->stmt && !c->stmt_cached) sql_stmt_free(c->stmt);
	c->stmt = NULL;
	c->stmt_cached = false;
	c->reprepared = false;
	c->num_fields = 0;

	if (ROPTIONAL_ENABLED(RDEBUG_ENABLED2, DEBUG_ENABLED2)) {
		unsigned int i, num = sql_num_params(query_ctx);

		ROPTIONAL(RDEBUG2, DEBUG2, "Executing prepared query: %pV", query_ctx->query);
		for (i = 0; i < num; i++) ROPTIONAL(RDEBUG2, DEBUG2, "  ?%u = '%pV'", i + 1,
						    fr_box_strvalue_buffer(query_ctx->params[i]));
	}

	(void) fr_rb_find((void **)&stmt, c->stmts, &(rlm_sql_mysql_stmt_t){ .query = query_ctx->query->vb_strvalue });
	if (stmt) {
		fr_dlist_remove(&c->stmt_lru, stmt);
		fr_dlist_insert_head(&c->stmt_lru, stmt);

		c->stmt = stmt;
		c->stmt_cached = true;
		if (sql_stmt_bind(c, query_ctx) < 0) {
			ROPTIONAL(RPERROR, PERROR, "Failed binding parameters");
			*err = 1;
			return 0;
		}
		c->op = SQL_MYSQL_OP_EXECUTE;
	} else {
		c->stmt = sql_stmt_alloc(c, query_ctx);
		if (!c->stmt) {
			*err = 1;
			return 0;
		}
		c->op = SQL_MYSQL_OP_PREPARE;
	}

	return sql_query_run(c, query_ctx, false, err);
}

/** Work out what to do about the current query failing
 *
 * An error from the server is on the connection.  Some errors from the client library are
 * only on the statement, and binding parameters can fail without either of them being set.
 */
static sql_rcode_t sql_query_error(rlm_sql_mysql_conn_t *c)
{
	unsigned int stmt_errno = (c->stmt && c->stmt->stmt) ? mysql_stmt_errno(c->stmt->stmt) : 0;

	if (!mysql_errno(c->sock) && !stmt_errno) return RLM_SQL_ERROR;

	return sql_check_error(c->sock, (int) stmt_errno);
}

/** Bind the columns of a statement's result, so that its rows can be fetched
 *
 * No buffers are given.  Fetching a row then tells us how long each value in it is.
 */
static int sql_stmt_bind_result(rlm_sql_mysql_conn_t *c)
{
	MYSQL_BIND	*bind;
	unsigned int	i;
	int		ret;

	TALLOC_FREE(c->lengths);
	TALLOC_FREE(c->nulls);
	if (!c->num_fields) return 0;

	MEM(c->lengths = talloc_zero_array(c, unsigned long, c->num_fields));
	MEM(c->nulls = talloc_zero_array(c, my_bool, c->num_fields));
	MEM(bind = talloc_zero_array(NULL, MYSQL_BIND, c->num_fields));
	for (i = 0; i < c->num_fields; i++) {
		bind[i].buffer_type = MYSQL_TYPE_STRING;
		bind[i].length = &c->lengths[i];
		bind[i].is_null = &c->nulls[i];
	}
	ret = mysql_stmt_bind_result(c->stmt->stmt, bind) ? -1 : 0;
	talloc_free(bind);

	return ret;
}

CC_NO_UBSAN(function) /* UBSAN: false positive - public vs private connection_t trips --fsanitize=function*/
static void sql_trunk_request_mux(UNUSED fr_event_list_t *el, trunk_connection_t *tconn,
				  connection_t *conn, UNUSED void *uctx)
{
	rlm_sql_mysql_conn_t	*sql_conn = talloc_get_type_abort(conn->h, rlm_sql_mysql_conn_t);
	char const		*log_prefix = conn->name;
	request_t		*request;
	trunk_request_t		*treq;
	fr_sql_query_t		*query_ctx;
	char const		*info;
	int			err;

	if (trunk_connection_pop_request(&treq, tconn) != 0) return;
	if (!treq) return;

	query_ctx = talloc_get_type_abort(treq->preq, fr_sql_query_t);
	request = query_ctx->request;

	/*
	 *	Each of the MariaDB async "start" calls returns a non-zero value
	 *	if they are waiting on I/O.
	 *	A return value of zero means that the operation completed.
	 */

	switch (query_ctx->status) {
	case SQL_QUERY_PREPARED:
		sql_conn->status = sql_query_start(sql_conn, query_ctx, &err);
		query_ctx->tconn = tconn;

		if (sql_conn->status) {
			ROPTIONAL(RDEBUG3, DEBUG3, "Waiting for IO");
			query_ctx->status = SQL_QUERY_SUBMITTED;
			sql_conn->query_ctx = query_ctx;
			trunk_request_signal_sent(treq);
			return;
		}

		if (err) {
			/*
			 *	Need to check what kind of error this is - it may
			 *	be a unique key conflict, we run the next query.
			 */
			info = mysql_info(sql_conn->sock);
			query_ctx->rcode = sql_query_error(sql_conn);
			if (info) ERROR("%s", info);
			switch (query_ctx->rcode) {
			case RLM_SQL_OK:
			case RLM_SQL_ALT_QUERY:
				break;

			default:
				query_ctx->status = SQL_QUERY_FAILED;
				trunk_request_signal_fail(treq);
				if (request) unlang_interpret_mark_runnable(request);
				return;
			}
		} else {
			query_ctx->rcode = RLM_SQL_OK;
		}
		query_ctx->status = SQL_QUERY_RETURNED;

		break;

	case SQL_QUERY_RETURNED:
		ROPTIONAL(RDEBUG2, DEBUG2, "Fetching results");
		fr_assert(query_ctx->tconn == tconn);
		if (sql_conn->stmt) {
			/*
			 *	Read all of the rows from the server, so that fetching
			 *	a row doesn't have to wait.
			 */
			sql_conn->status = 0;
			err = 0;
			if (sql_conn->num_fields) {
				if (sql_stmt_bind_result(sql_conn) < 0) {
					err = 1;
				} else {
					sql_conn->status = mysql_stmt_store_result_start(&err, sql_conn->stmt->stmt);
				}
			}
			if (!sql_conn->status && err) {
				query_ctx->rcode = sql_query_error(sql_conn);
				query_ctx->status = SQL_QUERY_FAILED;
				trunk_request_signal_fail(treq);
				if (request) unlang_interpret_mark_runnable(request);
				return;
			}
		} else {
			sql_conn->status = mysql_store_result_start(&sql_conn->result, sql_conn->sock);
		}

		if (sql_conn->status) {
			ROPTIONAL(RDEBUG3, DEBUG3, "Waiting for IO");
			query_ctx->status = SQL_QUERY_FETCHING_RESULTS;
			sql_conn->query_ctx = query_ctx;
			trunk_request_signal_sent(treq);
			return;
		}
		query_ctx->status = SQL_QUERY_RESULTS_FETCHED;
		query_ctx->rcode = RLM_SQL_OK;

		break;

	default:
		/*
		 *	The request outstanding on this connection returned
		 *	immediately, so we are not actually waiting for I/O.
		 */
		return;
	}

	/*
	 *	The current request is not waiting for I/O so the request can run
	 */
	ROPTIONAL(RDEBUG3, DEBUG3, "Got immediate response");
	trunk_request_signal_reapable(treq);
	if (request) unlang_interpret_mark_runnable(request);
}

CC_NO_UBSAN(function) /* UBSAN: false positive - public vs private connection_t trips --fsanitize=function*/
static void sql_trunk_request_demux(UNUSED fr_event_list_t *el, UNUSED trunk_connection_t *tconn,
				    connection_t *conn, UNUSED void *uctx)
{
	rlm_sql_mysql_conn_t	*sql_conn = talloc_get_type_abort(conn->h, rlm_sql_mysql_conn_t);
	char const		*log_prefix = conn->name;
	fr_sql_query_t		*query_ctx;
	char const		*info;
	int			err = 0;
	request_t		*request;

	/*
	 *	Lookup the outstanding SQL query for this connection.
	 *	There will only ever be one per tconn.
	 */
	query_ctx = sql_conn->query_ctx;

	/*
	 *	No outstanding query on this connection.
	 *	Should not happen, but added for safety.
	 */
	if (unlikely(!query_ctx)) return;

	switch (query_ctx->status) {
	case SQL_QUERY_SUBMITTED:
		sql_conn->status = sql_query_run(sql_conn, query_ctx, true, &err);
		break;

	case SQL_QUERY_FETCHING_RESULTS:
		if (sql_conn->stmt) {
			sql_conn->status = mysql_stmt_store_result_cont(&err, sql_conn->stmt->stmt, sql_conn->status);
		} else {
			sql_conn->status = mysql_store_result_cont(&sql_conn->result, sql_conn->sock, sql_conn->status);
		}
		break;

	default:
		/*
		 *	The request outstanding on this connection returned
		 *	immediately, so we are not actually waiting for I/O.
		 */
		return;
	}

	/*
	 *	Are we still waiting for any further I/O?
	 */
	if (sql_conn->status != 0) return;

	sql_conn->query_ctx = NULL;

	switch (query_ctx->status) {
	case SQL_QUERY_SUBMITTED:
		query_ctx->status = SQL_QUERY_RETURNED;
		break;

	case SQL_QUERY_FETCHING_RESULTS:
		query_ctx->status = SQL_QUERY_RESULTS_FETCHED;
		break;

	default:
		fr_assert(0);
	}

	request = query_ctx->request;
	if (request) unlang_interpret_mark_runnable(request);

	if (err) {
		info = mysql_info(sql_conn->sock);
		query_ctx->rcode = sql_query_error(sql_conn);
		if (info) ROPTIONAL(RERROR, ERROR, "%s", info);
		return;
	}

	query_ctx->rcode = RLM_SQL_OK;
}

CC_NO_UBSAN(function) /* UBSAN: false positive - public vs private connection_t trips --fsanitize=function*/
static void sql_request_cancel(connection_t *conn, void *preq, trunk_cancel_reason_t reason,
			       UNUSED void *uctx)
{
	fr_sql_query_t		*query_ctx = talloc_get_type_abort(preq, fr_sql_query_t);
	rlm_sql_mysql_conn_t	*sql_conn = talloc_get_type_abort(conn->h, rlm_sql_mysql_conn_t);

	if (reason != TRUNK_CANCEL_REASON_SIGNAL) return;

	/*
	 *	Prevent any further queries being enqueued on the trunk connection
	 *	since the cancellation mux will close the connection.
	 */
	if (query_ctx->tconn) trunk_connection_signal_inactive(query_ctx->tconn);

	if (!query_ctx->treq) return;
	if (sql_conn->query_ctx == query_ctx) sql_conn->query_ctx = NULL;
}

CC_NO_UBSAN(function) /* UBSAN: false positive - public vs private connection_t trips --fsanitize=function*/
static void sql_request_cancel_mux(UNUSED fr_event_list_t *el, trunk_connection_t *tconn,
				   connection_t *conn, UNUSED void *uctx)
{
	trunk_request_t	*treq;

	/*
	 *	The MariaDB non-blocking API doesn't have any cancellation functions -
	 *	rather you are expected to close the connection.
	 */
	if ((trunk_connection_pop_cancellation(&treq, tconn)) == 0) {
		trunk_request_signal_cancel_complete(treq);
		connection_signal_reconnect(conn, CONNECTION_EXPIRED);
	}
}

SQL_QUERY_FAIL
SQL_QUERY_RESUME

static unlang_action_t sql_select_query_resume(unlang_result_t *p_result, request_t *request, void *uctx)
{
	fr_sql_query_t		*query_ctx = talloc_get_type_abort(uctx, fr_sql_query_t);

	if (query_ctx->rcode != RLM_SQL_OK) RETURN_UNLANG_FAIL;

	if (query_ctx->status == SQL_QUERY_RETURNED) {
		trunk_request_requeue(query_ctx->treq);

		if (unlang_function_repeat_set(request, sql_select_query_resume) < 0) {
			query_ctx->rcode = RLM_SQL_ERROR;
			RETURN_UNLANG_FAIL;
		}

		return UNLANG_ACTION_YIELD;
	}

	RETURN_UNLANG_OK;
}

/** Capture our copy of the connection details for escaping purposes.
 *
 * After an "escape" connection has been started and again after it is
 * established.
 * Then close the connection.  mysql_real_escape_string only looks at one
 * flag inside the MYSQL structure, so no need to keep an open connection.
 */
static void _sql_escape_post_conn(connection_t *conn, UNUSED connection_state_t prev,
				  UNUSED connection_state_t state, void *uctx)
{
	rlm_sql_mysql_esc_ctx_t	*esc_ctx = talloc_get_type_abort(uctx, rlm_sql_mysql_esc_ctx_t);
	rlm_sql_mysql_conn_t	*c = talloc_get_type_abort(conn->h, rlm_sql_mysql_conn_t);

	esc_ctx->db = c->db;
	esc_ctx->ready = true;
	if (conn->state == CONNECTION_STATE_CONNECTED) connection_signal_halt(conn);
}


/** Allocate the argument used for the SQL escape function
 *
 * In this case, a dedicated connection is made to fetch server flags used by
 * the escape function, though no packets ever flow after the connection is made.
 * Once the server flags have been retrieved, the connection is closed, by a
 * watch function.
 */
static void *sql_escape_arg_alloc(TALLOC_CTX *ctx, fr_event_list_t *el, void *uctx)
{
	rlm_sql_t const	*inst = talloc_get_type_abort(uctx, rlm_sql_t);
	rlm_sql_mysql_esc_ctx_t	*esc_ctx;
	char const	*log_prefix = inst->name;

	MEM(esc_ctx = talloc_zero(ctx, rlm_sql_mysql_esc_ctx_t));
	esc_ctx->conn = connection_alloc(ctx, el,
				    &(connection_funcs_t){
					.init = _sql_connection_init,
					.close = _sql_connection_close,
				    },
				    inst->config.trunk_conf.conn_conf,
				    inst->name, inst);

	if (!esc_ctx->conn) {
		PERROR("Failed allocating state handler for SQL escape connection");
		talloc_free(esc_ctx);
		return NULL;
	}

	/*
	 *	The watch is run both after entering CONNECTING and CONNECTED
	 *	The first will capture the configured character set.  The second will
	 *	capture status returned by the server.
	 */
	connection_add_watch_post(esc_ctx->conn, CONNECTION_STATE_CONNECTING,
				  _sql_escape_post_conn, true, esc_ctx);
	connection_add_watch_post(esc_ctx->conn, CONNECTION_STATE_CONNECTED,
				  _sql_escape_post_conn, true, esc_ctx);

	connection_signal_init(esc_ctx->conn);
	return esc_ctx;
}

static void sql_escape_arg_free(void *uctx)
{
	rlm_sql_mysql_esc_ctx_t	*esc_ctx = talloc_get_type_abort(uctx, rlm_sql_mysql_esc_ctx_t);
	connection_signal_halt(esc_ctx->conn);
}

/* Exported to rlm_sql */
extern rlm_sql_driver_t rlm_sql_mysql;
rlm_sql_driver_t rlm_sql_mysql = {
	.common = {
		.name				= "sql_mysql",
		.magic				= MODULE_MAGIC_INIT,
		.inst_size			= sizeof(rlm_sql_mysql_t),
		.onload				= mod_load,
		.unload				= mod_unload,
		.config				= driver_config,
		.instantiate			= mod_instantiate
	},
	.flags				= RLM_SQL_RCODE_FLAGS_ALT_QUERY | RLM_SQL_PREPARED_QUERIES,
	.dialect			= &(rlm_sql_dialect_t){
		.placeholder = '?',
		.concat_open = "CONCAT(",
		.concat_sep = ", ",
		.type_text = "CHAR",
		.type_int = "SIGNED",
		/*
		 *	Not UNSIGNED.  Subtracting from an unsigned value is an
		 *	error if the result is negative, which it isn't for the
		 *	numeric literal that a parameter takes the place of.
		 */
		.type_numeric = "DECIMAL(20,0)",
		.type_double = "DOUBLE",
		.backslash = true,
		.dquote_string = true,
		.backtick = true,
		.hash_comment = true
	},
	.sql_query_resume		= sql_query_resume,
	.sql_select_query_resume	= sql_select_query_resume,
	.sql_num_rows			= sql_num_rows,
	.sql_affected_rows		= sql_affected_rows,
	.sql_fields			= sql_fields,
	.sql_fetch_row			= sql_fetch_row,
	.sql_free_result		= sql_free_result,
	.sql_error			= sql_error,
	.sql_finish_query		= sql_finish_query,
	.sql_finish_select_query	= sql_finish_query,
	.sql_escape_func		= sql_escape_func,
	.sql_escape_arg_alloc		= sql_escape_arg_alloc,
	.sql_escape_arg_free		= sql_escape_arg_free,
	.trunk_io_funcs = {
		.connection_alloc	= sql_trunk_connection_alloc,
		.connection_notify	= sql_trunk_connection_notify,
		.request_mux		= sql_trunk_request_mux,
		.request_demux		= sql_trunk_request_demux,
		.request_cancel_mux	= sql_request_cancel_mux,
		.request_cancel		= sql_request_cancel,
		.request_fail		= sql_request_fail,
	}
};

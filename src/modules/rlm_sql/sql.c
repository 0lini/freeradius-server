/*
 *  sql.c		rlm_sql - FreeRADIUS SQL Module
 *		Main code directly taken from ICRADIUS
 *
 * Version:	$Id$
 *
 *   This program is free software; you can redistribute it and/or modify
 *   it under the terms of the GNU General Public License as published by
 *   the Free Software Foundation; either version 2 of the License, or
 *   (at your option) any later version.
 *
 *   This program is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *   GNU General Public License for more details.
 *
 *   You should have received a copy of the GNU General Public License
 *   along with this program; if not, write to the Free Software
 *   Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301, USA
 *
 * @copyright 2001,2006 The FreeRADIUS server project
 * @copyright 2000 Mike Machado (mike@innercite.com)
 * @copyright 2000 Alan DeKok (aland@freeradius.org)
 * @copyright 2001 Chad Miller (cmiller@surfsouth.com)
 */

RCSID("$Id$")

#define LOG_PREFIX inst->name

#include	<freeradius-devel/server/base.h>
#include	<freeradius-devel/util/debug.h>

#include	<sys/file.h>
#include	<sys/stat.h>

#include	<ctype.h>

#include	"rlm_sql.h"

/*
 *	Translate rlm_sql rcodes to humanly
 *	readable reason strings.
 */
fr_table_num_sorted_t const sql_rcode_description_table[] = {
	{ L("need alt query"),	RLM_SQL_ALT_QUERY	},
	{ L("no connection"),	RLM_SQL_RECONNECT	},
	{ L("no more rows"),	RLM_SQL_NO_MORE_ROWS	},
	{ L("query invalid"),	RLM_SQL_QUERY_INVALID	},
	{ L("server error"),	RLM_SQL_ERROR		},
	{ L("success"),		RLM_SQL_OK		}
};
size_t sql_rcode_description_table_len = NUM_ELEMENTS(sql_rcode_description_table);

fr_table_num_sorted_t const sql_rcode_table[] = {
	{ L("alternate"),	RLM_SQL_ALT_QUERY	},
	{ L("empty"),		RLM_SQL_NO_MORE_ROWS	},
	{ L("error"),		RLM_SQL_ERROR		},
	{ L("invalid"),		RLM_SQL_QUERY_INVALID	},
	{ L("ok"),		RLM_SQL_OK		},
	{ L("reconnect"),	RLM_SQL_RECONNECT	}
};
size_t sql_rcode_table_len = NUM_ELEMENTS(sql_rcode_table);

/** Call the driver's sql_fetch_row function
 *
 * Calls the driver's sql_fetch_row logging any errors. On success, will
 * write row data to ``uctx->row``.
 *
 * The rcode within the query context is updated to
 *	- #RLM_SQL_OK on success.
 *	- other #sql_rcode_t constants on error.
 *
 * @param p_result	Result of current module call.
 * @param request	Current request.
 * @param uctx		query context containing query to execute.
 * @return an unlang_action_t.
 */
unlang_action_t rlm_sql_fetch_row(unlang_result_t *p_result, request_t *request, void *uctx)
{
	fr_sql_query_t	*query_ctx = talloc_get_type_abort(uctx, fr_sql_query_t);
	rlm_sql_t const	*inst = query_ctx->inst;

	if (!query_ctx->tconn) {
		ROPTIONAL(RERROR, ERROR, "Invalid connection");
		query_ctx->rcode = RLM_SQL_ERROR;
		RETURN_UNLANG_FAIL;
	}

	/*
	 *	We can't implement reconnect logic here, because the caller
	 *	may require the original connection to free up queries or
	 *	result sets associated with that connection.
	 */
	(inst->driver->sql_fetch_row)(p_result, request, query_ctx);
	switch (query_ctx->rcode) {
	case RLM_SQL_OK:
		fr_assert(query_ctx->row != NULL);
		RETURN_UNLANG_OK;

	case RLM_SQL_NO_MORE_ROWS:
		fr_assert(query_ctx->row == NULL);
		RETURN_UNLANG_OK;

	default:
		ROPTIONAL(RERROR, ERROR, "Error fetching row");
		rlm_sql_print_error(inst, request, query_ctx, false);
		RETURN_UNLANG_FAIL;
	}
}

/** Retrieve any errors from the SQL driver
 *
 * Retrieves errors from the driver from the last operation and writes them to
 * to request/global log, in the ERROR, WARN, INFO and DEBUG categories.
 *
 * @param inst Instance of rlm_sql.
 * @param request Current request, may be NULL.
 * @param query_ctx Query context to retrieve errors for.
 * @param force_debug Force all errors to be logged as debug messages.
 */
void rlm_sql_print_error(rlm_sql_t const *inst, request_t *request, fr_sql_query_t *query_ctx, bool force_debug)
{
	char const	*driver = inst->driver_submodule->name;
	sql_log_entry_t	log[20];
	size_t		num, i;
	TALLOC_CTX	*log_ctx;

	/*
	 *	Every driver reads the errors off the connection handle, which the
	 *	trunk frees when it closes the connection.  A query that failed
	 *	because its connection died is resumed after that has happened,
	 *	so there is nothing left to ask the driver for.
	 */
	if (!query_ctx->tconn || query_ctx->tconn->conn->is_closed) {
		ROPTIONAL(RERROR, ERROR, "%s: Connection closed", driver);
		return;
	}

	log_ctx = talloc_new(NULL);

	num = (inst->driver->sql_error)(log_ctx, log, (NUM_ELEMENTS(log)), query_ctx);
	if (num == 0) {
		ROPTIONAL(RERROR, ERROR, "Unknown error");
		talloc_free(log_ctx);
		return;
	}

	for (i = 0; i < num; i++) {
		if (force_debug) goto debug;

		switch (log[i].type) {
		case L_ERR:
			ROPTIONAL(RERROR, ERROR, "%s: %s", driver, log[i].msg);
			break;

		case L_WARN:
			ROPTIONAL(RWARN, WARN, "%s: %s", driver, log[i].msg);
			break;

		case L_INFO:
			ROPTIONAL(RINFO, INFO, "%s: %s", driver, log[i].msg);
			break;

		case L_DBG:
		default:
		debug:
			ROPTIONAL(RDEBUG2, DEBUG2, "%s: %s", driver, log[i].msg);
			break;
		}
	}

	talloc_free(log_ctx);
}

/** Automatically run the correct `finish` function when freeing an SQL query
 *
 * And mark any associated trunk request as complete.
 */
static int fr_sql_query_free(fr_sql_query_t *to_free)
{
	if (to_free->status > 0) {
		if (to_free->type == SQL_QUERY_SELECT) {
			(to_free->inst->driver->sql_finish_select_query)(to_free, &to_free->inst->config);
		} else {
			(to_free->inst->driver->sql_finish_query)(to_free, &to_free->inst->config);
		}
	}
	if (to_free->treq) trunk_request_signal_complete(to_free->treq);
	return 0;
}

/** Allocate an sql query structure
 *
 */
fr_sql_query_t *fr_sql_query_alloc(TALLOC_CTX *ctx, rlm_sql_t const *inst, request_t *request,
				   trunk_t *trunk, fr_value_box_t const *query, fr_sql_query_type_t type)
{
	fr_sql_query_t	*query_ctx;
	MEM(query_ctx = talloc(ctx, fr_sql_query_t));
	*query_ctx = (fr_sql_query_t) {
		.inst = inst,
		.request = request,
		.trunk = trunk,
		.query = query,
		.type = type
	};
	talloc_set_destructor(query_ctx, fr_sql_query_free);
	return query_ctx;
}

/** A run of boxes from an expanded query
 *
 * Either SQL text which came from the configuration, or data which will be sent to the
 * database as a parameter.
 */
typedef struct {
	char			*str;		//!< Contents of the boxes.
	size_t			len;		//!< Length of str.
	bool			param;		//!< This is data, and not SQL text.
	char const		*cast;		//!< SQL type of a parameter which came from a single number.
} sql_query_seg_t;

typedef struct {
	sql_query_seg_t		*seg;		//!< Text and parameters, in the order they appear in the query.
	size_t			num;		//!< Number of segments.
	size_t			text_len;	//!< Total length of all of the SQL text.
	size_t			params;		//!< Number of parameters.
} sql_query_segs_t;

/** Where we are in the SQL text of a query
 */
typedef enum {
	SQL_LEX_NORMAL = 0,			//!< Not in any of the below.
	SQL_LEX_STRING,				//!< In a 'string literal' which contains parameters.
	SQL_LEX_IDENT,				//!< In a "quoted identifier".
	SQL_LEX_DOLLAR,				//!< In a $$dollar quoted$$ or $tag$dollar quoted$tag$ string.
	SQL_LEX_COMMENT_LINE,			//!< In a -- comment.
	SQL_LEX_COMMENT_BLOCK			//!< In a C style comment.
} sql_lex_state_t;

/** The most parameters a prepared query can have
 *
 * This is the limit of the PostgreSQL and MySQL protocols.
 */
#define SQL_QUERY_PARAMS_MAX	65535

/** The most text a parameter adds to a query, i.e. CONCAT(', CAST(?65535 AS DOUBLE PRECISION), E')
 */
#define SQL_QUERY_PARAM_LEN	64

/** Write the placeholder for a parameter
 *
 * @return the length of the placeholder.
 */
static inline size_t sql_placeholder(char *out, rlm_sql_dialect_t const *dialect, unsigned int n)
{
	if (!dialect->numbered) {
		*out = dialect->placeholder;
		return 1;
	}

	return snprintf(out, 8, "%c%u", dialect->placeholder, n);
}

static inline bool sql_ident_char(char c)
{
	return isalnum((uint8_t) c) || (c == '_') || (c == '$') || ((uint8_t) c >= 0x80);
}

/** Split the boxes produced by expanding a query into SQL text and parameters
 *
 * Strings which are safe for the driver are SQL text.  That is the literal text of the query in the
 * configuration, and the output of functions such as %sql.safe() and %sql.escape().  Everything
 * else is data.  Adjacent boxes of the same kind are merged, just as they would be if the query
 * were concatenated.
 *
 * Numbers are always data, even though they need no escaping, as otherwise every timestamp or
 * counter would produce a different statement.
 */
static int sql_query_segments(TALLOC_CTX *ctx, sql_query_segs_t *segs, rlm_sql_t const *inst,
			      fr_value_box_list_t *list)
{
	fr_value_box_list_foreach(list, vb) {
		char const	*str;
		char const	*cast = NULL;
		char		*buff;
		size_t		len;
		bool		param;
		sql_query_seg_t	*seg;

		switch (vb->type) {
		case FR_TYPE_NULL:
			continue;

		case FR_TYPE_GROUP:
			if (sql_query_segments(ctx, segs, inst, &vb->vb_group) < 0) return -1;
			continue;

		case FR_TYPE_STRING:
			str = vb->vb_strvalue;
			len = vb->vb_length;
			break;

		/*
		 *	The same as the cast to a string which happens when a
		 *	query is concatenated.
		 */
		case FR_TYPE_OCTETS:
			str = (char const *) vb->vb_octets;
			len = vb->vb_length;
			break;

		default:
			/*
			 *	Use the name of an enum, and not ::name
			 */
			if (vb->enumv && vb->enumv->flags.has_value) {
				str = fr_dict_enum_name_by_value(vb->enumv, vb);
				if (str) {
					len = strlen(str);
					break;
				}
			}

			if (fr_value_box_aprint(ctx, &buff, vb, NULL) < 0) return -1;
			str = buff;
			len = talloc_strlen(buff);

			/*
			 *	A number which isn't in quotes is a numeric literal,
			 *	so its placeholder is given the type that the literal
			 *	would have had.  Without one, the database can't work
			 *	out what "$1 - $2" means.
			 */
			switch (vb->type) {
			case FR_TYPE_UINT8:
			case FR_TYPE_UINT16:
			case FR_TYPE_UINT32:
			case FR_TYPE_INT8:
			case FR_TYPE_INT16:
			case FR_TYPE_INT32:
			case FR_TYPE_INT64:
				cast = inst->driver->dialect->type_int;
				break;

			case FR_TYPE_UINT64:
			case FR_TYPE_SIZE:
				cast = inst->driver->dialect->type_numeric;
				break;

			case FR_TYPE_FLOAT32:
			case FR_TYPE_FLOAT64:
				cast = inst->driver->dialect->type_double;
				break;

			default:
				break;
			}
			break;
		}

		if (len == 0) continue;

		/*
		 *	Neither the query nor its parameters are sent with a
		 *	length, so this would truncate them.
		 */
		if (memchr(str, '\0', len)) {
			fr_strerror_const("Query contains a NUL byte");
			return -1;
		}

		param = !((vb->type == FR_TYPE_STRING) && fr_value_box_is_safe_for(vb, inst->driver));

		if (segs->num && (segs->seg[segs->num - 1].param == param)) {
			seg = &segs->seg[segs->num - 1];
			MEM(seg->str = talloc_bstr_append(ctx, seg->str, str, len));
			seg->len += len;
			seg->cast = NULL;

		} else {
			MEM(segs->seg = talloc_realloc(ctx, segs->seg, sql_query_seg_t, segs->num + 1));
			seg = &segs->seg[segs->num++];
			*seg = (sql_query_seg_t) {
				.len = len,
				.param = param,
				.cast = cast
			};
			MEM(seg->str = talloc_bstrndup(ctx, str, len));

			if (param && (++segs->params > SQL_QUERY_PARAMS_MAX)) {
				fr_strerror_printf("Query has more than %d parameters", SQL_QUERY_PARAMS_MAX);
				return -1;
			}
		}

		if (!param) segs->text_len += len;
	}

	return 0;
}

/** Turn the expansion of a query from the module configuration into the query to run
 *
 * For most instances the expansion has already been escaped and concatenated, and is the query.
 *
 * For an instance which uses prepared queries, the expansion is the list of boxes which the
 * query expanded to.  The SQL text in that list becomes a statement, with a numbered placeholder
 * ($1, $2, ...) wherever the list holds data, and the data becomes the parameters which are sent
 * alongside the statement.  The statement only depends on the configuration and not on the request,
 * so the driver can prepare it once for each connection.  The data is never parsed as SQL, so it
 * does not need escaping.
 *
 * Queries are written with quotes around expansions, i.e. "... WHERE username = '%{User-Name}'"
 * A placeholder inside of quotes is just text, so the quoting is rewritten:
 *
 @verbatim
   username = '%{User-Name}'               username = $1
   nasid = '%{NAS-Identifier}:%{NAS-Port}' nasid = ('' || CAST($1 AS TEXT) || ':' || CAST($2 AS TEXT) || '')
   acctsessiontime = %{Acct-Session-Time}  acctsessiontime = CAST($1 AS BIGINT)
 @endverbatim
 *
 * This understands string literals, E'' strings, dollar quoted strings, quoted identifiers and
 * comments.  An expansion can only be a parameter in the first two.
 *
 * @param[in] ctx	to allocate the query in.
 * @param[out] params	the parameters of the query.  NULL if the query does not have any, in which
 *			case it is a plain text query.  Parented by the query.
 * @param[in] inst	of rlm_sql.
 * @param[in] request	Current request.
 * @param[in] list	the query expanded to.  Consumed when a prepared query is produced.
 * @return
 *	- The query to run.
 *	- NULL if the expansion was empty, or could not be turned into a prepared query.
 */
fr_value_box_t *sql_query_prepare(TALLOC_CTX *ctx, char const ***params, rlm_sql_t const *inst,
				  request_t *request, fr_value_box_list_t *list)
{
	TALLOC_CTX		*pool;
	sql_query_segs_t	segs = {};
	sql_lex_state_t		state = SQL_LEX_NORMAL;
	fr_value_box_t		*query = NULL;
	char const		**our_params = NULL;
	char			*buff, *p;
	size_t			i;
	unsigned int		n = 0;			/* Number of the last parameter */
	size_t			skip = 0;		/* Text at the start of the next segment to ignore */
	bool			placed = false;		/* The placeholder for the next parameter has been written */
	bool			estring = false;	/* String literal uses backslash escapes */
	char			quote = '\'';		/* What ends the current string literal or identifier */
	rlm_sql_dialect_t const	*dialect = inst->driver->dialect;
	char const		*tag = NULL;		/* Delimiter of the current dollar quoted string */
	size_t			tag_len = 0;

	*params = NULL;

	if (!inst->config.prepared) return fr_value_box_list_pop_head(list);

	if (fr_value_box_list_empty(list)) return NULL;

	pool = talloc_new(NULL);
	if (sql_query_segments(pool, &segs, inst, list) < 0) {
	error:
		RPEDEBUG("Failed creating prepared query");
		talloc_free(pool);
		fr_value_box_list_talloc_free(list);
		return NULL;
	}

	/*
	 *	i.e. %sql(%{control.Query}).  There would be nothing to prepare.
	 */
	if (segs.params && !segs.text_len) {
		fr_strerror_printf("The whole query is an expansion, and cannot be passed as a parameter.  "
				   "If it is SQL text use %%%s.safe(...)", inst->name);
		goto error;
	}

	MEM(p = buff = talloc_array(pool, char, segs.text_len + (segs.params * SQL_QUERY_PARAM_LEN) + 1));
	if (segs.params) MEM(our_params = talloc_array(pool, char const *, segs.params));

	for (i = 0; i < segs.num; i++) {
		sql_query_seg_t	*seg = &segs.seg[i];
		sql_query_seg_t	*next = (i + 1) < segs.num ? &segs.seg[i + 1] : NULL;
		char const	*q, *end;

		if (seg->param) {
			our_params[n++] = talloc_steal(our_params, seg->str);

			if (placed) {
				placed = false;
				continue;
			}

			switch (state) {
			case SQL_LEX_NORMAL:
				/*
				 *	i.e. radacct_%{...}, which would be a part of an
				 *	identifier, and that can't be a parameter.
				 */
				if (((p > buff) && sql_ident_char(p[-1])) || (next && sql_ident_char(next->str[0]))) {
					fr_strerror_printf("Expansion %u is part of a word, and cannot be passed as "
							   "a parameter.  If it is SQL text use %%%s.safe(...)",
							   n, inst->name);
					goto error;
				}
				if (seg->cast) {
					p += sprintf(p, "CAST(");
					p += sql_placeholder(p, dialect, n);
					p += sprintf(p, " AS %s)", seg->cast);
				} else {
					p += sql_placeholder(p, dialect, n);
				}
				break;

			case SQL_LEX_STRING:
				p += sprintf(p, "%c%sCAST(", quote, dialect->concat_sep);
				p += sql_placeholder(p, dialect, n);
				p += sprintf(p, " AS %s)%s%s%c", dialect->type_text, dialect->concat_sep,
					     (estring && !dialect->backslash) ? "E" : "", quote);
				break;

			default:
				fr_strerror_printf("Expansion %u is in a quoted identifier, dollar quoted string or "
						   "comment, and cannot be passed as a parameter.  "
						   "If it is SQL text use %%%s.safe(...)", n, inst->name);
				goto error;
			}
			continue;
		}

		q = seg->str + skip;
		end = seg->str + seg->len;
		skip = 0;

		while (q < end) {
			switch (state) {
			case SQL_LEX_NORMAL:
			{
				char const	*r;
				char		*word = p;
				size_t		prefix = 0;
				bool		closed = false;

				if (((*q == '"') && !dialect->dquote_string) || ((*q == '`') && dialect->backtick)) {
					quote = *q;
					state = SQL_LEX_IDENT;
					break;
				}

				if ((*q == '[') && dialect->bracket) {
					quote = ']';
					state = SQL_LEX_IDENT;
					break;
				}

				if ((*q == '#') && dialect->hash_comment) {
					state = SQL_LEX_COMMENT_LINE;
					break;
				}

				if ((*q == '-') && ((q + 1) < end) && (q[1] == '-')) {
					*p++ = *q++;
					state = SQL_LEX_COMMENT_LINE;
					break;
				}

				if ((*q == '/') && ((q + 1) < end) && (q[1] == '*')) {
					*p++ = *q++;
					state = SQL_LEX_COMMENT_BLOCK;
					break;
				}

				/*
				 *	$$ or $tag$ starts a string which ends at the next
				 *	$$ or $tag$.  $1 is not a tag, and neither is the
				 *	end of a word.
				 */
				if (dialect->dollar_quote && (*q == '$') && ((p == buff) || !sql_ident_char(p[-1]))) {
					r = q + 1;
					if ((r < end) && !isdigit((uint8_t) *r)) {
						while ((r < end) && (isalnum((uint8_t) *r) || (*r == '_'))) r++;
						if ((r < end) && (*r == '$')) {
							tag = q;
							tag_len = (r - q) + 1;
							memcpy(p, q, tag_len);
							p += tag_len;
							q += tag_len;
							state = SQL_LEX_DOLLAR;
							continue;
						}
					}
				}

				if ((*q != '\'') && !((*q == '"') && dialect->dquote_string)) break;
				quote = *q;

				/*
				 *	Start of a string literal.  Does it have a prefix,
				 *	i.e. E'', N'', B'', X'' or U&''?  A longer word is
				 *	a keyword with no space after it.
				 */
				estring = dialect->backslash;
				while ((word > buff) && sql_ident_char(word[-1])) word--;
				if ((p - word) == 1) {
					switch (*word) {
					case 'e':
					case 'E':
						if (!dialect->estring) break;
						estring = true;
						prefix = 1;
						break;

					case 'b':
					case 'B':
					case 'n':
					case 'N':
					case 'x':
					case 'X':
						prefix = 1;
						break;

					default:
						break;
					}
				} else if ((word == p) && ((p - buff) >= 2) && (p[-1] == '&') &&
					   ((p[-2] == 'u') || (p[-2] == 'U')) &&
					   (((p - buff) == 2) || !sql_ident_char(p[-3]))) {
					prefix = 2;
				}

				/*
				 *	Parameters are always in their own segment, so a
				 *	literal which ends in this one doesn't have any.
				 */
				for (r = q + 1; r < end; r++) {
					if (estring && (*r == '\\')) {
						r++;
						continue;
					}
					if (*r != quote) continue;
					if (((r + 1) < end) && (r[1] == quote)) {
						r++;
						continue;
					}
					closed = true;
					break;
				}
				if (closed || !next) {
					if (!closed) r = end - 1;
					memcpy(p, q, (r - q) + 1);
					p += (r - q) + 1;
					q = r + 1;
					continue;
				}

				/*
				 *	'%{...}' with nothing else in the quotes, the quotes
				 *	are replaced by the placeholder.
				 */
				if (((q + 1) == end) && (word == p) && !prefix && ((i + 2) < segs.num)) {
					sql_query_seg_t *after = &segs.seg[i + 2];

					if ((after->str[0] == quote) &&
					    ((after->len == 1) ||
					     ((after->str[1] != quote) && !sql_ident_char(after->str[1])))) {
						p += sql_placeholder(p, dialect, n + 1);
						placed = true;
						skip = 1;
						goto next;
					}
				}

				/*
				 *	Anything else is turned into a concatenation.  That
				 *	needs to be in brackets so that an operator which
				 *	follows the literal applies to all of it, i.e. '...'::inet
				 */
				{
					size_t open_len = strlen(dialect->concat_open);

					memmove(p - prefix + open_len, p - prefix, prefix);
					memcpy(p - prefix, dialect->concat_open, open_len);
					p += open_len;
				}
				state = SQL_LEX_STRING;
			}
				break;

			case SQL_LEX_STRING:
				if (estring && (*q == '\\') && ((q + 1) < end)) {
					*p++ = *q++;
					break;
				}
				if (*q != quote) break;
				if (((q + 1) < end) && (q[1] == quote)) {
					*p++ = *q++;
					break;
				}
				*p++ = *q++;
				*p++ = ')';
				state = SQL_LEX_NORMAL;
				continue;

			case SQL_LEX_IDENT:
				if (*q == quote) state = SQL_LEX_NORMAL;
				break;

			case SQL_LEX_DOLLAR:
				if ((*q == '$') && ((size_t) (end - q) >= tag_len) && (memcmp(q, tag, tag_len) == 0)) {
					memcpy(p, q, tag_len);
					p += tag_len;
					q += tag_len;
					state = SQL_LEX_NORMAL;
					continue;
				}
				break;

			case SQL_LEX_COMMENT_LINE:
				if (*q == '\n') state = SQL_LEX_NORMAL;
				break;

			case SQL_LEX_COMMENT_BLOCK:
				if ((*q == '*') && ((q + 1) < end) && (q[1] == '/')) {
					*p++ = *q++;
					state = SQL_LEX_NORMAL;
				}
				break;
			}

			*p++ = *q++;
		}
	next:
		continue;
	}

	MEM(query = fr_value_box_alloc_null(ctx));
	if (fr_value_box_bstrndup(query, query, NULL, buff, p - buff, false) < 0) {
		TALLOC_FREE(query);
		goto error;
	}
	fr_value_box_mark_safe_for(query, inst->driver);

	if (our_params) *params = talloc_steal(query, our_params);

	talloc_free(pool);
	fr_value_box_list_talloc_free(list);

	return query;
}

/** Push a query from the module configuration onto the stack for expansion
 *
 * Normally the query is expanded to a string, with the values which are expanded into it
 * being escaped along the way.
 *
 * If the instance uses prepared queries, then the values aren't escaped, and need to be
 * kept apart from the text of the query, so that #sql_query_expanded can tell which is which.
 * That means expanding the xlat inside of the tmpl, which leaves us with the list of boxes
 * the tmpl would have escaped and concatenated.
 *
 * @param[in] ctx	to allocate boxes in.
 * @param[out] p_result	Whether the query was expanded, to be passed to #sql_query_expanded.
 * @param[out] out	Where to write the expansion.
 * @param[in] request	Current request.
 * @param[in] inst	Module instance.
 * @param[in] vpt	The query.
 * @return
 *	- 0 on success.
 *	- -1 on failure.
 */
int sql_query_push(TALLOC_CTX *ctx, unlang_result_t *p_result, fr_value_box_list_t *out,
		   request_t *request, rlm_sql_t const *inst, tmpl_t const *vpt)
{
	if (inst->config.prepared && tmpl_is_xlat(vpt)) {
		*p_result = UNLANG_RESULT_RCODE(RLM_MODULE_FAIL);
		return unlang_xlat_push(ctx, p_result, out, request, tmpl_xlat(vpt), UNLANG_SUB_FRAME);
	}

	*p_result = UNLANG_RESULT_RCODE(RLM_MODULE_OK);
	return unlang_tmpl_push(ctx, NULL, out, request, vpt, NULL, UNLANG_SUB_FRAME);
}

/** Get the query to run from an expansion pushed by #sql_query_push
 *
 * @param[in] ctx	to allocate the query in.
 * @param[out] params	Parameters for the query, if it is a prepared query.
 * @param[in] inst	Module instance.
 * @param[in] request	Current request.
 * @param[in] result	of the expansion.
 * @param[in] list	the query was expanded to.
 * @return
 *	- The query to run.
 *	- NULL if there was no expansion, or it failed.
 */
fr_value_box_t *sql_query_expanded(TALLOC_CTX *ctx, char const ***params, rlm_sql_t const *inst, request_t *request,
				   unlang_result_t const *result, fr_value_box_list_t *list)
{
	/*
	 *	An xlat which fails can leave the start of the query in the list.
	 */
	if (result->rcode != RLM_MODULE_OK) {
		fr_value_box_list_talloc_free(list);
		*params = NULL;
		return NULL;
	}

	return sql_query_prepare(ctx, params, inst, request, list);
}

/** Change the rules used to parse a query, if the query will be run as a prepared query
 *
 * The values in a prepared query are sent as they are.  If the expansions in the query
 * were cast or escaped when they are expanded, then they would be marked as safe and
 * treated as text of the query.
 *
 * This only applies to queries which the module expands itself with #sql_query_push.
 * A query which is expanded for the module is a string by the time the module sees it,
 * so the values in it still need to be escaped.
 *
 * @param[in,out] rules	which will be used to parse the query.
 * @param[in] inst	Module instance.
 * @param[in] rule	call_env rule for the query.
 */
void sql_query_rules_prepared(tmpl_rules_t *rules, rlm_sql_t const *inst, call_env_parser_t const *rule)
{
	if (!inst->config.prepared || !call_env_parse_only(rule->flags)) return;

	rules->cast = FR_TYPE_NULL;
	rules->escape = (tmpl_escape_t) {};
}

/** Yield processing after submitting a trunk request.
 */
static unlang_action_t sql_trunk_query_start(UNUSED unlang_result_t *p_result,
					     UNUSED request_t *request, UNUSED void *uctx)
{
	return UNLANG_ACTION_YIELD;
}

/** Cancel an SQL query submitted on a trunk
 */
static void sql_trunk_query_cancel(request_t *request, UNUSED fr_signal_t action, void *uctx)
{
	fr_sql_query_t	*query_ctx = talloc_get_type_abort(uctx, fr_sql_query_t);
	trunk_request_t	*treq;

	if (!query_ctx->treq) return;
	treq = query_ctx->treq;

	/*
	 *	A reapable trunk request has already completed.
	 */
	if (unlikely(treq->state == TRUNK_REQUEST_STATE_REAPABLE)) {
		fr_sql_query_free(query_ctx);
		query_ctx->treq = NULL;
		query_ctx->status = SQL_QUERY_PREPARED;
		query_ctx->tconn = NULL;
		return;
	}

	RDEBUG2("Forcefully cancelling query %pV", query_ctx->query);

	/*
	 *	The query_ctx needs to be parented by the treq so that it still exists
	 *	when the cancel_mux callback is run.
	 */
	if (query_ctx->inst->driver->trunk_io_funcs.request_cancel_mux) talloc_steal(treq, query_ctx);
	query_ctx->treq = NULL;

	trunk_request_signal_cancel(treq);
}

/** Submit an SQL query using a trunk connection.
 *
 * @param p_result	Result of current module call.
 * @param request	Current request.
 * @param uctx		query context containing query to execute.
 * @return an unlang_action_t.
 */
unlang_action_t rlm_sql_trunk_query(unlang_result_t *p_result, request_t *request, void *uctx)
{
	fr_sql_query_t	*query_ctx = talloc_get_type_abort(uctx, fr_sql_query_t);
	trunk_enqueue_t	status;

	fr_assert(query_ctx->trunk);

	/* There's no query to run, return an error */
	if (query_ctx->query->vb_length == 0) {
		if (request) REDEBUG("Zero length query");
		RETURN_UNLANG_INVALID;
	}

	/*
	 *	If the query already has a treq, and that is not in the "init" state
	 *	then this is part of an ongoing transaction and needs requeueing
	 *	to submit on the same connection.
	 */
	if (query_ctx->treq && query_ctx->treq->state != TRUNK_REQUEST_STATE_INIT) {
		status = trunk_request_requeue(query_ctx->treq);
	} else {
		status = trunk_request_enqueue(&query_ctx->treq, query_ctx->trunk, request, query_ctx, NULL);
	}
	switch (status) {
	case TRUNK_ENQUEUE_OK:
	case TRUNK_ENQUEUE_IN_BACKLOG:
		/*
		 *	Drivers such as SQLite which are synchronous run the query immediately
		 *	on queueing.  If the query fails then the trunk request will be failed
		 *	in which case the query_ctx will no longer have a trunk request.
		 */
		if (!query_ctx->treq) RETURN_UNLANG_FAIL;

		/*
		 *	Synchronous drivers will have processed the query and set the
		 *	state of the trunk request to reapable - so in that case don't
		 *	yield (in sql_trunk_query_start)
		 */
		if (unlang_function_push_with_result(/* allow the caller of rlm_sql_trunk_query to get at the rcode */p_result,
						     request,
						     query_ctx->treq->state == TRUNK_REQUEST_STATE_REAPABLE ?
							NULL : sql_trunk_query_start,
						     query_ctx->type == SQL_QUERY_SELECT ?
							query_ctx->inst->driver->sql_select_query_resume :
							query_ctx->inst->driver->sql_query_resume,
						     sql_trunk_query_cancel, FR_SIGNAL_ALLOW(FR_SIGNAL_CANCEL),
						     UNLANG_SUB_FRAME, query_ctx) < 0) RETURN_UNLANG_FAIL;
		p_result->rcode = RLM_MODULE_OK;
		return UNLANG_ACTION_PUSHED_CHILD;

	default:
		REDEBUG("Unable to enqueue SQL query");
		query_ctx->status = SQL_QUERY_FAILED;
		query_ctx->rcode = RLM_SQL_ERROR;
		RETURN_UNLANG_FAIL;
	}
}

/** Process the results of an SQL query to produce a map list.
 *
 */
static unlang_action_t sql_get_map_list_resume(unlang_result_t *p_result, request_t *request, void *uctx)
{
	fr_sql_map_ctx_t	*map_ctx = talloc_get_type_abort(uctx, fr_sql_map_ctx_t);
	tmpl_rules_t		lhs_rules = (tmpl_rules_t) {
		.attr = {
			.dict_def = request->local_dict,
			.list_def = map_ctx->list,
			.list_presence = TMPL_ATTR_LIST_ALLOW
		}
	};
	tmpl_rules_t	rhs_rules = lhs_rules;
	fr_sql_query_t	*query_ctx = map_ctx->query_ctx;
	rlm_sql_row_t	row;
	map_t		*parent = NULL;
	rlm_sql_t const	*inst = map_ctx->inst;

	rhs_rules.attr.list_def = request_attr_request;

	if (query_ctx->rcode != RLM_SQL_OK) {
		rlm_sql_print_error(inst, request, query_ctx, false);
		RETURN_UNLANG_FAIL;
	}

	while ((inst->fetch_row(p_result, request, query_ctx) == UNLANG_ACTION_CALCULATE_RESULT) &&
	       (query_ctx->rcode == RLM_SQL_OK)) {
		map_t *map;

		row = query_ctx->row;
		if (!row[2] || !row[3] || !row[4]) {
			RPERROR("SQL query returned NULL values");
			RETURN_UNLANG_FAIL;
		}
		if (map_afrom_fields(map_ctx->ctx, &map, &parent, request, row[2], row[4], row[3],
				     &lhs_rules, &rhs_rules,
				     !(inst->config.expand_rhs || map_ctx->expand_rhs)) < 0) {
			REDEBUG("Data read from SQL cannot be parsed.");
			REDEBUG("    %s", row[2]);
			REDEBUG("    %s", row[4]);
			REDEBUG("    %s", row[3]);
			RETURN_UNLANG_FAIL;
		}
		if (!map->parent) map_list_insert_tail(map_ctx->out, map);

		map_ctx->rows++;
	}
	talloc_free(query_ctx);

	RETURN_UNLANG_OK;
}

/** Submit the query to get any user / group check or reply pairs
 *
 */
unlang_action_t sql_get_map_list(unlang_result_t *p_result, request_t *request, fr_sql_map_ctx_t *map_ctx, trunk_t *trunk)
{
	rlm_sql_t const	*inst = map_ctx->inst;

	fr_assert(request);
	fr_assert(map_ctx->query);

	MEM(map_ctx->query_ctx = fr_sql_query_alloc(map_ctx->ctx, inst, request, trunk,
						    map_ctx->query, SQL_QUERY_SELECT));
	map_ctx->query_ctx->params = map_ctx->params;

	if (unlang_function_push_with_result(p_result,
					     request,
					     NULL,
					     sql_get_map_list_resume,
					     NULL, FR_SIGNAL_NONE,
					     UNLANG_SUB_FRAME,
					    map_ctx) < 0) return UNLANG_ACTION_FAIL;

	return unlang_function_push_with_result(/* discard, sql_get_map_list_resume uses query_ctx->rcode */ NULL,
						request,
						inst->select,
						NULL,
						NULL, FR_SIGNAL_NONE,
						UNLANG_SUB_FRAME,
						map_ctx->query_ctx);
}

/** Write a parameter of a prepared query as an SQL string literal
 *
 * A value with a backslash or a control character in it is written as an E'' string, which
 * means the same thing whatever "standard_conforming_strings" is set to, and keeps the query
 * on one line.
 */
static void sql_query_log_param(fr_sbuff_t *out, rlm_sql_dialect_t const *dialect, char const *param)
{
	char const	*q;
	bool		estring = dialect->backslash;

	/*
	 *	Where there are no backslash escapes, the value is written as it
	 *	is, with only the quotes doubled.
	 */
	if (!dialect->backslash && !dialect->estring) {
		(void) fr_sbuff_in_char(out, '\'');
		for (q = param; *q; q++) {
			if (*q == '\'') (void) fr_sbuff_in_char(out, '\'');
			(void) fr_sbuff_in_char(out, *q);
		}
		(void) fr_sbuff_in_char(out, '\'');
		return;
	}

	for (q = param; !estring && *q; q++) {
		if ((*q == '\\') || ((uint8_t) *q < 0x20) || (*q == 0x7f)) {
			estring = true;
			break;
		}
	}

	if (estring && !dialect->backslash) (void) fr_sbuff_in_char(out, 'E');
	(void) fr_sbuff_in_char(out, '\'');
	for (q = param; *q; q++) {
		switch (*q) {
		case '\'':
			(void) fr_sbuff_in_strcpy(out, "''");
			break;

		case '\\':
			(void) fr_sbuff_in_strcpy(out, estring ? "\\\\" : "\\");
			break;

		case '\n':
			(void) fr_sbuff_in_strcpy(out, estring ? "\\n" : "\n");
			break;

		case '\r':
			(void) fr_sbuff_in_strcpy(out, estring ? "\\r" : "\r");
			break;

		case '\t':
			(void) fr_sbuff_in_strcpy(out, estring ? "\\t" : "\t");
			break;

		default:
			if (estring && !dialect->backslash && (((uint8_t) *q < 0x20) || (*q == 0x7f))) {
				(void) fr_sbuff_in_sprintf(out, "\\x%02x", (uint8_t) *q);
				break;
			}
			(void) fr_sbuff_in_char(out, *q);
			break;
		}
	}
	(void) fr_sbuff_in_char(out, '\'');
}

/** Put the parameters of a prepared query back into its text
 *
 * The statement which is sent to the database has $1..$n where the values go.  That's no use
 * in a log which is read to see what was done, or replayed into a database.  This produces a
 * query which does the same thing as the prepared one, with each placeholder replaced by its
 * value as a string literal.
 *
 * Placeholders are only looked for where #sql_query_prepare writes them, i.e. not in string
 * literals, quoted identifiers, dollar quoted strings or comments.
 *
 * @param[in] ctx	to allocate the query in.
 * @param[in] query	statement with placeholders.
 * @param[in] params	talloc array of the parameters.
 * @return the query, with values in it.
 */
static char *sql_query_log_expand(TALLOC_CTX *ctx, rlm_sql_dialect_t const *dialect, char const *query,
				  char const **params)
{
	fr_sbuff_t			sbuff;
	fr_sbuff_uctx_talloc_t		tctx;
	size_t				num = talloc_array_length(params);
	char const			*q = query, *end = query + strlen(query);
	sql_lex_state_t			state = SQL_LEX_NORMAL;
	bool				estring = false;
	char const			*tag = NULL;
	size_t				tag_len = 0;
	int				depth = 0;
	char				quote = '\'';
	size_t				next = 0;		/* Next parameter, if they're not numbered */

	MEM(fr_sbuff_init_talloc(ctx, &sbuff, &tctx, (end - query) + 64, SIZE_MAX));

	while (q < end) {
		switch (state) {
		case SQL_LEX_NORMAL:
			if (((*q == '"') && !dialect->dquote_string) || ((*q == '`') && dialect->backtick)) {
				quote = *q;
				state = SQL_LEX_IDENT;
				break;
			}

			if ((*q == '[') && dialect->bracket) {
				quote = ']';
				state = SQL_LEX_IDENT;
				break;
			}

			if ((*q == '\'') || (*q == '"')) {
				quote = *q;
				estring = dialect->backslash ||
					  (dialect->estring && (q > query) && ((q[-1] == 'e') || (q[-1] == 'E')) &&
					   (((q - query) == 1) || !sql_ident_char(q[-2])));
				state = SQL_LEX_STRING;
				break;
			}

			if ((*q == '#') && dialect->hash_comment) {
				state = SQL_LEX_COMMENT_LINE;
				break;
			}

			if ((*q == '-') && (q[1] == '-')) {
				state = SQL_LEX_COMMENT_LINE;
				break;
			}

			if ((*q == '/') && (q[1] == '*')) {
				(void) fr_sbuff_in_char(&sbuff, *q++);
				depth = 1;
				state = SQL_LEX_COMMENT_BLOCK;
				break;
			}

			if (*q == dialect->placeholder) {
				if (!dialect->numbered) {
					if (next < num) {
						sql_query_log_param(&sbuff, dialect, params[next++]);
						q++;
						continue;
					}
					break;
				}

				if (isdigit((uint8_t) q[1]) && ((q == query) || !sql_ident_char(q[-1]))) {
					char		*r;
					unsigned long	n = strtoul(q + 1, &r, 10);

					if ((n >= 1) && (n <= num)) {
						sql_query_log_param(&sbuff, dialect, params[n - 1]);
						q = r;
						continue;
					}
				}
			}

			if (!dialect->dollar_quote || (*q != '$') || ((q > query) && sql_ident_char(q[-1]))) break;

			if (!isdigit((uint8_t) q[1])) {
				char const *r = q + 1;

				while (isalnum((uint8_t) *r) || (*r == '_')) r++;
				if (*r == '$') {
					tag = q;
					tag_len = (r - q) + 1;
					(void) fr_sbuff_in_bstrncpy(&sbuff, q, tag_len);
					q += tag_len;
					state = SQL_LEX_DOLLAR;
					continue;
				}
			}
			break;

		case SQL_LEX_STRING:
			if (estring && (*q == '\\') && q[1]) {
				(void) fr_sbuff_in_char(&sbuff, *q++);
				break;
			}
			if (*q != quote) break;
			if (q[1] == quote) {
				(void) fr_sbuff_in_char(&sbuff, *q++);
				break;
			}
			state = SQL_LEX_NORMAL;
			break;

		case SQL_LEX_IDENT:
			if (*q == quote) state = SQL_LEX_NORMAL;
			break;

		case SQL_LEX_DOLLAR:
			if ((*q == '$') && ((size_t) (end - q) >= tag_len) && (memcmp(q, tag, tag_len) == 0)) {
				(void) fr_sbuff_in_bstrncpy(&sbuff, q, tag_len);
				q += tag_len;
				state = SQL_LEX_NORMAL;
				continue;
			}
			break;

		case SQL_LEX_COMMENT_LINE:
			if (*q == '\n') state = SQL_LEX_NORMAL;
			break;

		case SQL_LEX_COMMENT_BLOCK:
			if ((*q == '/') && (q[1] == '*')) {
				(void) fr_sbuff_in_char(&sbuff, *q++);
				depth++;
			} else if ((*q == '*') && (q[1] == '/')) {
				(void) fr_sbuff_in_char(&sbuff, *q++);
				if (--depth == 0) state = SQL_LEX_NORMAL;
			}
			break;
		}

		(void) fr_sbuff_in_char(&sbuff, *q++);
	}

	return fr_sbuff_start(&sbuff);
}

/** Log a query to a file
 *
 * @param[in] inst	of rlm_sql.
 * @param[in] filename	to write the query to.
 * @param[in] query	which is being run.
 * @param[in] params	of the query if it is a prepared query, otherwise NULL.  They are
 *			written into the query in place of their placeholders, so that the
 *			log has the values in it whether or not queries are prepared.
 */
void rlm_sql_query_log(rlm_sql_t const *inst, char const *filename, char const *query, char const **params)
{
	int fd;
	size_t len;
	char *expanded = NULL;
	bool failed = false;	/* Write the log message outside of the critical region */

	if (params && inst->driver->dialect) {
		query = expanded = sql_query_log_expand(NULL, inst->driver->dialect, query, params);
	}

	fd = exfile_open(inst->ef, filename, 0640, 0, NULL);
	if (fd < 0) {
		ERROR("Couldn't open logfile '%s': %s", filename, fr_syserror(errno));
		talloc_free(expanded);

		return;
	}

	len = strlen(query);
	if ((write(fd, query, len) < 0) || (write(fd, ";\n", 2) < 0)) failed = true;

	if (failed) ERROR("Failed writing to logfile '%s': %s", filename, fr_syserror(errno));

	exfile_close(inst->ef, fd);
	talloc_free(expanded);
}

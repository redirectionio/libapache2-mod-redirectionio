#include "redirectionio_protocol.h"
#include "http_log.h"
#include "apr_strings.h"

#define htonll(x) ((1==htonl(1)) ? (x) : ((uint64_t)htonl((x) & 0xFFFFFFFF) << 32) | htonl((x) >> 32))
#define ntohll(x) ((1==ntohl(1)) ? (x) : ((uint64_t)ntohl((x) & 0xFFFFFFFF) << 32) | ntohl((x) >> 32))

static char errbuf[1024];

static apr_status_t redirectionio_send_uint8(redirectionio_connection *conn, unsigned char uint8);

static apr_status_t redirectionio_send_uint16(redirectionio_connection *conn, apr_uint16_t uint16);

static apr_status_t redirectionio_send_uint32(redirectionio_connection *conn, apr_uint32_t uint32);

static apr_status_t redirectionio_send_string(redirectionio_connection *conn, const char *string, apr_size_t buf_size);

static apr_status_t redirectionio_read_uint32(redirectionio_connection *conn, apr_uint32_t *uint32);

static apr_status_t redirectionio_read_string(redirectionio_connection *conn, char *string, apr_size_t buf_size);

static apr_status_t redirectionio_send_protocol_header(redirectionio_connection *conn, const char *project_key, apr_uint16_t command, request_rec *r);

static void redirectionio_protocol_set_fingerprint(request_rec *r, redirectionio_config *config, struct REDIRECTIONIO_Request *request, const char *name, redirectionio_fingerprint *fingerprint);

apr_status_t redirectionio_protocol_match(redirectionio_connection *conn, redirectionio_context *ctx, request_rec *r, const char *project_key) {
    apr_uint32_t                    alen;
    apr_status_t                    rv;
    struct REDIRECTIONIO_HeaderMap  *first_header = NULL, *current_header = NULL;
    const char                      *request_serialized, *scheme;
    char                            *action_serialized;
    const apr_array_header_t        *tarr;
    const apr_table_entry_t         *telts;
    int                             i, allow_scheme_override = 0;
    redirectionio_config            *config = (redirectionio_config*) ap_get_module_config(r->per_dir_config, &redirectionio_module);

    // Create request header map
    // First header from request
    if (redirectionio_protocol_capture_request_headers(r, &first_header) != APR_SUCCESS) {
        return APR_EGENERAL;
    }

    // Then header from config
    if (config->headers_set != NULL) {
        tarr = apr_table_elts(config->headers_set);
        telts = (const apr_table_entry_t*)tarr->elts;

        for (i = 0; i < tarr->nelts; i++) {
            current_header = (struct REDIRECTIONIO_HeaderMap *) apr_palloc(r->pool, sizeof(struct REDIRECTIONIO_HeaderMap));

            if (current_header == NULL) {
                return APR_EGENERAL;
            }

            current_header->name = (const char *)telts[i].key;
            current_header->value = (const char *)telts[i].val;
            current_header->next = first_header;

            first_header = current_header;
        }
    }

    // Create redirection io request
    scheme = config->scheme;

    if (scheme == NULL) {
        // apache only reports https when it terminates TLS itself, so this is a guess
        scheme = r->parsed_uri.scheme ? r->parsed_uri.scheme : ap_http_scheme(r);
        allow_scheme_override = 1;
    }

    ctx->request = (struct REDIRECTIONIO_Request *)redirectionio_request_create(r->unparsed_uri, r->hostname, scheme, r->method, first_header);

    if (ctx->request == NULL) {
        return APR_EGENERAL;
    }

    // let a trusted proxy's Forwarded header correct what we could only guess; no directive forces
    // the host on apache, so it is always overridable
    redirectionio_request_set_forwarded(ctx->request, r->useragent_ip, config->trusted_proxies, (uint8_t)allow_scheme_override, 1);

    redirectionio_protocol_set_fingerprint(r, config, ctx->request, "tls", config->tls_fingerprint);
    redirectionio_protocol_set_fingerprint(r, config, ctx->request, "tcp", config->tcp_fingerprint);
    redirectionio_protocol_set_fingerprint(r, config, ctx->request, "http2", config->http2_fingerprint);

    // Serialize request
    request_serialized = redirectionio_request_json_serialize(ctx->request);

    if (request_serialized == NULL) {
        return APR_EGENERAL;
    }

    // Send protocol header
    rv = redirectionio_send_protocol_header(conn, project_key, REDIRECTIONIO_PROTOCOL_COMMAND_MATCH_ACTION, r);

    if (rv != APR_SUCCESS) {
        redirectionio_string_drop(request_serialized);

        return rv;
    }

    // Send serialized request length
    rv = redirectionio_send_uint32(conn, strlen(request_serialized));

    if (rv != APR_SUCCESS) {
        redirectionio_string_drop(request_serialized);
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, "mod_redirectionio: Error sending request length: %s", apr_strerror(rv, errbuf, sizeof(errbuf)));

        return rv;
    }

    // Send serialized request
    rv = redirectionio_send_string(conn, request_serialized, strlen(request_serialized));
    redirectionio_string_drop(request_serialized);

    if (rv != APR_SUCCESS) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, "mod_redirectionio: Error sending request: %s", apr_strerror(rv, errbuf, sizeof(errbuf)));

        return rv;
    }

    // Read action length
    rv = redirectionio_read_uint32(conn, &alen);

    if (rv != APR_SUCCESS) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, "mod_redirectionio: Error recv action length: %s", apr_strerror(rv, errbuf, sizeof(errbuf)));

        return rv;
    }

    // Read action
    action_serialized = apr_palloc(r->pool, alen + 1);

    if (action_serialized == NULL) {
        return APR_EGENERAL;
    }

    if (alen > 0) {
        rv = redirectionio_read_string(conn, action_serialized, alen);

        if (rv != APR_SUCCESS) {
            ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, "mod_redirectionio: Error recv action: %s", apr_strerror(rv, errbuf, sizeof(errbuf)));

            return rv;
        }

        // Unserialize action
        ctx->action = (struct REDIRECTIONIO_Action *)redirectionio_action_json_deserialize(action_serialized);
        ctx->action_match_time = apr_time_now() / 1000;
    }

    return APR_SUCCESS;
}

apr_status_t redirectionio_protocol_log(redirectionio_connection *conn, redirectionio_context *ctx, request_rec *r, const char *project_key) {
    apr_size_t      wlen;
    apr_status_t    rv;
    request_rec     *response = r;
    const char      *log;

    // Only trust last response for data
    while (response->next) {
        response = response->next;
    }

    log = redirectionio_api_create_log_in_json(ctx->request, response->status, ctx->response_headers, ctx->action, PROXY_VERSION_STR(PROXY_VERSION), response->request_time / 1000, ctx->action_match_time, ctx->proxy_response_time, r->useragent_ip);

    if (log == NULL) {
        return APR_EGENERAL;
    }

    // Send protocol header
    rv = redirectionio_send_protocol_header(conn, project_key, REDIRECTIONIO_PROTOCOL_COMMAND_LOG, r);

    if (rv != APR_SUCCESS) {
        redirectionio_string_drop(log);

        return rv;
    }

    wlen = strlen(log);
    rv = redirectionio_send_uint32(conn, wlen);

    if (rv != APR_SUCCESS) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, "mod_redirectionio: Error sending log command length: %s", apr_strerror(rv, errbuf, sizeof(errbuf)));
        redirectionio_string_drop(log);

        return rv;
    }

    rv = apr_socket_send(conn->rio_sock, log, &wlen);

    if (rv != APR_SUCCESS) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, "mod_redirectionio: Error sending log command data: %s", apr_strerror(rv, errbuf, sizeof(errbuf)));
        redirectionio_string_drop(log);

        return rv;
    }

    redirectionio_string_drop(log);

    return APR_SUCCESS;
}

/* Send a rule-count command for a request that was executed but not logged (its logging
 * was disabled by a "configuration" action): only the applied rule ids are sent, to
 * count their executions. */
apr_status_t redirectionio_protocol_rule_count(redirectionio_connection *conn, redirectionio_context *ctx, request_rec *r, const char *project_key) {
    apr_size_t      wlen;
    apr_status_t    rv;
    const char      *rule_ids;

    rule_ids = redirectionio_action_get_applied_rule_ids(ctx->action);

    if (rule_ids == NULL) {
        return APR_SUCCESS;
    }

    // Send protocol header
    rv = redirectionio_send_protocol_header(conn, project_key, REDIRECTIONIO_PROTOCOL_COMMAND_RULE_COUNT, r);

    if (rv != APR_SUCCESS) {
        redirectionio_string_drop(rule_ids);

        return rv;
    }

    wlen = strlen(rule_ids);
    rv = redirectionio_send_uint32(conn, wlen);

    if (rv != APR_SUCCESS) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, "mod_redirectionio: Error sending rule count command length: %s", apr_strerror(rv, errbuf, sizeof(errbuf)));
        redirectionio_string_drop(rule_ids);

        return rv;
    }

    rv = apr_socket_send(conn->rio_sock, rule_ids, &wlen);

    if (rv != APR_SUCCESS) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, "mod_redirectionio: Error sending rule count command data: %s", apr_strerror(rv, errbuf, sizeof(errbuf)));
        redirectionio_string_drop(rule_ids);

        return rv;
    }

    redirectionio_string_drop(rule_ids);

    return APR_SUCCESS;
}

apr_status_t redirectionio_protocol_send_filter_headers(redirectionio_context *ctx, request_rec *r) {
    char                            *name_str, *value_str;
    struct REDIRECTIONIO_HeaderMap  *first_header = NULL;
    redirectionio_config            *config = (redirectionio_config*) ap_get_module_config(r->per_dir_config, &redirectionio_module);

    if (redirectionio_protocol_capture_response_headers(r, &first_header) != APR_SUCCESS) {
        return APR_EGENERAL;
    }

    first_header = (struct REDIRECTIONIO_HeaderMap *)redirectionio_action_header_filter_filter(ctx->action, first_header, ctx->backend_response_status_code, config->show_rule_ids == 1);

    // Free old response headers if set (can happen on internal redirects where
    // the context is reused and this filter runs again)
    if (ctx->response_headers != NULL) {
        redirectionio_header_map_drop(ctx->response_headers);
    }

    ctx->response_headers = first_header;

    // Even if error returns success, as it does not affect anything
    if (first_header == NULL) {
        return APR_SUCCESS;
    }

    apr_table_clear(r->headers_out);

    while (first_header != NULL) {
        if (first_header->name != NULL && first_header->value != NULL) {
            if (strcasecmp(first_header->name, "Content-Type") == 0) {
                ap_set_content_type(r, apr_pstrdup(r->pool, first_header->value));
            }

            name_str = apr_pstrdup(r->pool, first_header->name);
            value_str = apr_pstrdup(r->pool, first_header->value);

            apr_table_setn(r->headers_out, name_str, value_str);
        }

        first_header = first_header->next;
    }

    return APR_SUCCESS;
}

apr_status_t redirectionio_protocol_capture_request_headers(request_rec *r, struct REDIRECTIONIO_HeaderMap **first_header) {
    const apr_array_header_t        *tarr = apr_table_elts(r->headers_in);
    const apr_table_entry_t         *telts = (const apr_table_entry_t*)tarr->elts;
    struct REDIRECTIONIO_HeaderMap  *current_header;
    int                             i;

    for (i = 0; i < tarr->nelts; i++) {
        current_header = (struct REDIRECTIONIO_HeaderMap *) apr_palloc(r->pool, sizeof(struct REDIRECTIONIO_HeaderMap));

        if (current_header == NULL) {
            return APR_EGENERAL;
        }

        current_header->name = (const char *)telts[i].key;
        current_header->value = (const char *)telts[i].val;
        current_header->next = *first_header;

        *first_header = current_header;
    }

    return APR_SUCCESS;
}

apr_status_t redirectionio_protocol_filter_request_headers(redirectionio_context *ctx, request_rec *r) {
    struct REDIRECTIONIO_HeaderMap  *reversed_headers = NULL, *first_header = NULL, *current_header, *next_header;
    const struct REDIRECTIONIO_HeaderMap *filtered_headers, *filtered_header;

    if (redirectionio_protocol_capture_request_headers(r, &reversed_headers) != APR_SUCCESS) {
        return APR_EGENERAL;
    }

    // Captured headers are in reverse order, the filter keeps the order it is given
    for (current_header = reversed_headers; current_header != NULL; current_header = next_header) {
        next_header = current_header->next;
        current_header->next = first_header;
        first_header = current_header;
    }

    filtered_headers = redirectionio_action_request_header_filter_filter(ctx->action, first_header);

    // No request header filter for this action: leave the request untouched
    if (filtered_headers == NULL) {
        return APR_SUCCESS;
    }

    apr_table_clear(r->headers_in);

    for (filtered_header = filtered_headers; filtered_header != NULL; filtered_header = filtered_header->next) {
        if (filtered_header->name != NULL && filtered_header->value != NULL) {
            apr_table_addn(r->headers_in, apr_pstrdup(r->pool, filtered_header->name), apr_pstrdup(r->pool, filtered_header->value));
        }
    }

    redirectionio_header_map_drop(filtered_headers);

    return APR_SUCCESS;
}

apr_status_t redirectionio_protocol_capture_response_headers(request_rec *r, struct REDIRECTIONIO_HeaderMap **first_header) {
    const apr_array_header_t        *tarr = apr_table_elts(r->headers_out);
    const apr_table_entry_t         *telts = (const apr_table_entry_t*)tarr->elts;
    struct REDIRECTIONIO_HeaderMap  *current_header;
    int                             i;

    for (i = 0; i < tarr->nelts; i++) {
        current_header = (struct REDIRECTIONIO_HeaderMap *) apr_palloc(r->pool, sizeof(struct REDIRECTIONIO_HeaderMap));

        if (current_header == NULL) {
            return APR_EGENERAL;
        }

        current_header->name = (const char *)telts[i].key;
        current_header->value = (const char *)telts[i].val;
        current_header->next = *first_header;

        *first_header = current_header;
    }

    if (r->content_type) {
        current_header = (struct REDIRECTIONIO_HeaderMap *) apr_palloc(r->pool, sizeof(struct REDIRECTIONIO_HeaderMap));

        if (current_header == NULL) {
            return APR_EGENERAL;
        }

        current_header->name = (const char *)"Content-Type";
        current_header->value = (const char *)r->content_type;
        current_header->next = *first_header;

        *first_header = current_header;
    }

    return APR_SUCCESS;
}

static apr_status_t redirectionio_send_uint8(redirectionio_connection *conn, unsigned char uint8) {
    apr_size_t  slen = sizeof(unsigned char);

    return apr_socket_send(conn->rio_sock, (char *)&uint8, &slen);
}

static apr_status_t redirectionio_send_uint16(redirectionio_connection *conn, apr_uint16_t uint16) {
    apr_status_t    rv;
    apr_size_t      srlen = sizeof(apr_uint16_t);
    apr_size_t      serlen = sizeof(apr_uint16_t);
    apr_size_t      sdrlen = 0;

    uint16 = htons(uint16);

    while (sdrlen < serlen) {
        rv = apr_socket_send(conn->rio_sock, (char *)(&uint16 + sdrlen), &srlen);

        if (rv != APR_SUCCESS) {
            return rv;
        }

        sdrlen += srlen;
        srlen = serlen - sdrlen;
    }

    return APR_SUCCESS;
}

static apr_status_t redirectionio_send_uint32(redirectionio_connection *conn, apr_uint32_t uint32) {
    apr_status_t    rv;
    apr_size_t      srlen = sizeof(apr_uint32_t);
    apr_size_t      serlen = sizeof(apr_uint32_t);
    apr_size_t      sdrlen = 0;

    uint32 = htonl(uint32);

    while (sdrlen < serlen) {
        rv = apr_socket_send(conn->rio_sock, (char *)(&uint32 + sdrlen), &srlen);

        if (rv != APR_SUCCESS) {
            return rv;
        }

        sdrlen += srlen;
        srlen = serlen - sdrlen;
    }

    return APR_SUCCESS;
}

static apr_status_t redirectionio_send_string(redirectionio_connection *conn, const char *string, apr_size_t buf_size) {
    apr_status_t    rv;
    apr_size_t      srlen = buf_size;
    apr_size_t      sdrlen = 0;

    while (sdrlen < buf_size) {
        rv = apr_socket_send(conn->rio_sock, (char *)(string + sdrlen), &srlen);

        if (rv != APR_SUCCESS) {
            return rv;
        }

        sdrlen += srlen;
        srlen = buf_size - sdrlen;
    }

    return APR_SUCCESS;
}

static apr_status_t redirectionio_read_uint32(redirectionio_connection *conn, apr_uint32_t *uint32) {
    apr_status_t    rv;
    apr_size_t      srlen = sizeof(apr_uint32_t);
    apr_size_t      serlen = sizeof(apr_uint32_t);
    apr_size_t      sdrlen = 0;

    while (sdrlen < serlen) {
        rv = apr_socket_recv(conn->rio_sock, (char *)(uint32 + sdrlen), &srlen);

        if (rv != APR_SUCCESS) {
            return rv;
        }

        sdrlen += srlen;
        srlen = serlen - sdrlen;
    }

    *uint32 = ntohl(*uint32);

    return APR_SUCCESS;
}

static apr_status_t redirectionio_read_string(redirectionio_connection *conn, char *string, apr_size_t buf_size) {
    apr_status_t    rv;
    apr_size_t      srlen = buf_size;
    apr_size_t      sdrlen = 0;

    while (sdrlen < buf_size) {
        rv = apr_socket_recv(conn->rio_sock, (char *)(string + sdrlen), &srlen);

        if (rv != APR_SUCCESS) {
            return rv;
        }

        sdrlen += srlen;
        srlen = buf_size - sdrlen;
    }

    *(string + buf_size) = '\0';

    return APR_SUCCESS;
}

static apr_status_t redirectionio_send_protocol_header(redirectionio_connection *conn, const char *project_key, apr_uint16_t command, request_rec *r) {
    apr_status_t    rv;

    // Send protocol major version
    rv = redirectionio_send_uint8(conn, REDIRECTIONIO_PROTOCOL_VERSION_MAJOR);

    if (rv != APR_SUCCESS) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, "mod_redirectionio: Error sending protocol major version: %s", apr_strerror(rv, errbuf, sizeof(errbuf)));

        return rv;
    }

    // Send protocol minor version
    rv = redirectionio_send_uint8(conn, REDIRECTIONIO_PROTOCOL_VERSION_MINOR);

    if (rv != APR_SUCCESS) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, "mod_redirectionio: Error sending protocol minor version: %s", apr_strerror(rv, errbuf, sizeof(errbuf)));

        return rv;
    }

    if (strlen(project_key) > 255) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, "mod_redirectionio: Size of token cannot exceed 255 characters");

        return APR_EGENERAL;
    }

    // Send project key length
    unsigned char project_key_len = (unsigned char)strlen(project_key);
    rv = redirectionio_send_uint8(conn, project_key_len);

    if (rv != APR_SUCCESS) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, "mod_redirectionio: Error sending project key length: %s", apr_strerror(rv, errbuf, sizeof(errbuf)));

        return rv;
    }

    rv = redirectionio_send_string(conn, project_key, strlen(project_key));

    if (rv != APR_SUCCESS) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, "mod_redirectionio: Error sending project key: %s", apr_strerror(rv, errbuf, sizeof(errbuf)));

        return rv;
    }

    rv = redirectionio_send_uint16(conn, command);

    if (rv != APR_SUCCESS) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, "mod_redirectionio: Error sending command: %s", apr_strerror(rv, errbuf, sizeof(errbuf)));

        return rv;
    }

    return APR_SUCCESS;
}

apr_status_t redirectionio_context_cleanup(void *context) {
    redirectionio_context           *ctx = (redirectionio_context *)context;

    if (ctx->request != NULL) {
        redirectionio_request_drop(ctx->request);
    }

    if (ctx->action != NULL) {
        redirectionio_action_drop(ctx->action);
        ctx->action = NULL;
    }

    if (ctx->response_headers != NULL) {
        redirectionio_header_map_drop(ctx->response_headers);
        ctx->response_headers = NULL;
    }

    // Drop the body filter if the response never reached EOS in the body
    // filtering (aborted connection, error path, HEAD request, ...)
    if (ctx->body_filter != NULL) {
        redirectionio_action_body_filter_drop(ctx->body_filter);
        ctx->body_filter = NULL;
    }

    return APR_SUCCESS;
}

static void redirectionio_protocol_set_fingerprint(request_rec *r, redirectionio_config *config, struct REDIRECTIONIO_Request *request, const char *name, redirectionio_fingerprint *fingerprint) {
    const char  *err = NULL;
    const char  *value;

    if (fingerprint == NULL) {
        return;
    }

    // a client could send the header a proxy in front is expected to set; mod_remoteip only
    // changes useragent_ip, the connection keeps the address of the peer
    if (!fingerprint->always && !redirectionio_trusted_proxies_contains(config->trusted_proxies, r->connection->client_ip)) {
        return;
    }

    value = ap_expr_str_exec(r, fingerprint->expr, &err);

    if (err != NULL) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r, "mod_redirectionio: cannot evaluate the %s fingerprint: %s", name, err);

        return;
    }

    if (value != NULL && value[0] != '\0') {
        redirectionio_request_set_fingerprint(request, name, value);
    }
}

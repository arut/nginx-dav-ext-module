#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include <libxml/parser.h>
#include "ngx_http_dav_ext_module.h"

#define NGX_HTTP_DAV_EXT_NODE_PROPUPDATE 0x01
#define NGX_HTTP_DAV_EXT_NODE_SET_REMOVE 0x02
#define NGX_HTTP_DAV_EXT_NODE_PROP       0x04

#define INIT_PROP_COUNT 20
#define MAX_PROP_COUNT  256


typedef struct {
    const xmlChar *namespace;
    const xmlChar *name;
} ngx_http_dav_ext_propatch_property_t;

typedef struct {
    ngx_http_dav_ext_xml_base_t         base;       /* must be first */
    ngx_uint_t                          nodes;
    ngx_uint_t                          level;
    ngx_int_t                           error;
    ngx_array_t                        *properties;
    ngx_http_request_t                 *request;
} ngx_http_dav_ext_propatch_xml_ctx_t;

static void ngx_http_dav_ext_proppatch_xml_start(void *data,
    const xmlChar *localname, const xmlChar *prefix, const xmlChar *uri,
    int nb_namespaces, const xmlChar **namespaces, int nb_attributes,
    int nb_defaulted, const xmlChar **attributes);
static void ngx_http_dav_ext_proppatch_xml_end(void *data,
    const xmlChar *localname, const xmlChar *prefix, const xmlChar *uri);
static ngx_int_t ngx_http_dav_ext_proppatch(ngx_http_request_t *r,
    char* propstats);
static char *ngx_http_dav_ext_proppatch_create_propstats(ngx_http_request_t *r,
    ngx_array_t* properties);

void ngx_http_dav_ext_proppatch_handler(ngx_http_request_t *r)
{
    size_t                                root;
    ngx_buf_t                            *b;
    ngx_err_t                             err;
    ngx_str_t                             path;
    ngx_chain_t                          *cl;
    ngx_file_info_t                       fi;
    xmlSAXHandler                         sax;
    xmlParserCtxtPtr                      pctx;
    ngx_http_dav_ext_propatch_xml_ctx_t   xctx;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http dav_ext proppatch handler");

    if (ngx_http_map_uri_to_path(r, &path, &root, 0) == NULL) {
        ngx_http_finalize_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
        return;
    }

    if (ngx_file_info(path.data, &fi) == NGX_FILE_ERROR) {
        err = ngx_errno;

        if (err == NGX_ENOENT || err == NGX_ENOTDIR) {
            ngx_http_finalize_request(r, NGX_HTTP_NOT_FOUND);
            return;
        }

        ngx_log_error(NGX_LOG_ERR, r->connection->log, err,
                      ngx_file_info_n " \"%s\" failed", path.data);
        ngx_http_finalize_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
        return;
    }

    ngx_memzero(&xctx, sizeof(ngx_http_dav_ext_propatch_xml_ctx_t));
    xctx.properties = ngx_array_create(r->pool, INIT_PROP_COUNT * 2,
                      sizeof(ngx_http_dav_ext_propatch_property_t));
    xctx.request = r;

    if (xctx.properties == NULL) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "ngx_array_create() failed");
        ngx_http_finalize_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
        return;
    }

    ngx_memzero(&sax, sizeof(xmlSAXHandler));
    sax.initialized = XML_SAX2_MAGIC;
    sax.internalSubset = ngx_http_dav_ext_xml_doctype;
    sax.startElementNs = ngx_http_dav_ext_proppatch_xml_start;
    sax.endElementNs = ngx_http_dav_ext_proppatch_xml_end;

    pctx = xmlCreatePushParserCtxt(&sax, &xctx, NULL, 0, NULL);
    if (pctx == NULL) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "xmlCreatePushParserCtxt() failed");
        ngx_http_finalize_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
        return;
    }

    xctx.base.pctx = pctx;

    /*
     * Without this libxml2 reports "&" in namespace names as "&#38;".
     * Clients cannot define entities, as DOCTYPE is rejected.
     */

    xmlCtxtUseOptions(pctx, XML_PARSE_NOENT|XML_PARSE_NONET);

    for (cl = r->request_body->bufs; cl; cl = cl->next) {
        b = cl->buf;

        if (b->in_file) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "PROPPATCH client body is in file, "
                          "you may want to increase client_body_buffer_size");
            xmlFreeParserCtxt(pctx);
            ngx_http_finalize_request(r,
                                      NGX_HTTP_REQUEST_ENTITY_TOO_LARGE);
            return;
        }

        if (ngx_buf_special(b)) {
            continue;
        }

        if (xmlParseChunk(pctx, (const char *) b->pos, b->last - b->pos, 0)) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "xmlParseChunk() failed");
            xmlFreeParserCtxt(pctx);
            ngx_http_finalize_request(r, NGX_HTTP_BAD_REQUEST);
            return;
        }
    }

    /* also detects empty and truncated bodies */

    if (xmlParseChunk(pctx, NULL, 0, 1)) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "PROPPATCH client body is not well-formed XML");
        xmlFreeParserCtxt(pctx);
        ngx_http_finalize_request(r, NGX_HTTP_BAD_REQUEST);
        return;
    }

    if (xctx.error) {
        xmlFreeParserCtxt(pctx);
        ngx_http_finalize_request(r, xctx.error);
        return;
    }

    char *propstats = ngx_http_dav_ext_proppatch_create_propstats(r,
                                           xctx.properties);
    if (propstats == NULL) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "ngx_http_dav_ext_proppatch_create_propstats() failed");
        ngx_array_destroy(xctx.properties);
        xmlFreeParserCtxt(pctx);
        ngx_http_finalize_request(r, NGX_HTTP_INTERNAL_SERVER_ERROR);
        return;
    }

    ngx_array_destroy(xctx.properties);
    xmlFreeParserCtxt(pctx);

    ngx_http_finalize_request(r, ngx_http_dav_ext_proppatch(r, propstats));
}

void
ngx_http_dav_ext_proppatch_xml_start(void *data, const xmlChar *localname,
    const xmlChar *prefix, const xmlChar *uri, int nb_namespaces,
    const xmlChar **namespaces, int nb_attributes, int nb_defaulted,
    const xmlChar **attributes)
{
    ngx_uint_t                            dav;
    ngx_http_dav_ext_propatch_property_t *prop;
    ngx_http_dav_ext_propatch_xml_ctx_t  *xctx = data;

    dav = (uri != NULL && ngx_strcmp(uri, "DAV:") == 0);

    /*
     * The meaning of an element depends on its level only, so property names
     * and values may contain elements named "prop", "set" and so on.
     */

    switch (++xctx->level) {

    case 1:
        if (dav && ngx_strcmp(localname, "propertyupdate") == 0) {
            xctx->nodes |= NGX_HTTP_DAV_EXT_NODE_PROPUPDATE;
            break;
        }

        ngx_log_error(NGX_LOG_ERR, xctx->request->connection->log, 0,
                      "PROPPATCH root element is not DAV:propertyupdate");
        xctx->error = NGX_HTTP_BAD_REQUEST;
        break;

    case 2:
        if ((xctx->nodes & NGX_HTTP_DAV_EXT_NODE_PROPUPDATE) && dav
            && (ngx_strcmp(localname, "set") == 0
                || ngx_strcmp(localname, "remove") == 0))
        {
            xctx->nodes |= NGX_HTTP_DAV_EXT_NODE_SET_REMOVE;
        }

        break;

    case 3:
        if ((xctx->nodes & NGX_HTTP_DAV_EXT_NODE_SET_REMOVE) && dav
            && ngx_strcmp(localname, "prop") == 0)
        {
            xctx->nodes |= NGX_HTTP_DAV_EXT_NODE_PROP;
        }

        break;

    case 4:
        if (!(xctx->nodes & NGX_HTTP_DAV_EXT_NODE_PROP) || xctx->error) {
            break;
        }

        if (xctx->properties->nelts == MAX_PROP_COUNT) {
            ngx_log_error(NGX_LOG_ERR, xctx->request->connection->log, 0,
                          "too many properties in PROPPATCH request");
            xctx->error = NGX_HTTP_BAD_REQUEST;
            break;
        }

        prop = ngx_array_push(xctx->properties);
        if (prop == NULL) {
            xctx->error = NGX_HTTP_INTERNAL_SERVER_ERROR;
            break;
        }

        /* the strings are valid until the XML parser is freed */

        prop->name = localname;
        prop->namespace = uri;

        break;
    }
}

void
ngx_http_dav_ext_proppatch_xml_end(void *data, const xmlChar *localname,
    const xmlChar *prefix, const xmlChar *uri)
{
    ngx_http_dav_ext_propatch_xml_ctx_t *xctx = data;

    switch (xctx->level--) {

    case 2:
        xctx->nodes &= ~NGX_HTTP_DAV_EXT_NODE_SET_REMOVE;
        break;

    case 3:
        xctx->nodes &= ~NGX_HTTP_DAV_EXT_NODE_PROP;
        break;
    }
}


char*
ngx_http_dav_ext_proppatch_create_propstats(ngx_http_request_t *r,
    ngx_array_t *properties)
{
    size_t                                size, len;
    u_char                               *buffer, *dst, *ns;
    ngx_str_t                             uri;
    ngx_uint_t                            i;
    ngx_http_dav_ext_propatch_property_t *props = properties->elts;

    static u_char head[] =
        "<?xml version=\"1.0\" encoding=\"utf-8\" ?>\n"
        "<D:multistatus xmlns:D=\"DAV:\">\n"
        "<D:response>\n"
        "<D:href>";

    static u_char head_end[] =
        "</D:href>\n";

    static u_char propstat[] =
        "<D:propstat>\n"
        "<D:prop><";

    static u_char xmlns[] =
        " xmlns=\"";

    static u_char propstat_end[] =
        "\"/></D:prop>\n"
        "<D:status>HTTP/1.1 403 Forbidden</D:status>\n"
        "</D:propstat>\n";

    static u_char tail[] =
        "</D:response>\n"
        "</D:multistatus>\n";

    /* percent-encode the path first, then escape it for XML */

    uri.len = r->uri.len + 2 * ngx_escape_uri(NULL, r->uri.data, r->uri.len,
                                              NGX_ESCAPE_URI);
    uri.data = ngx_pnalloc(r->pool, uri.len);
    if (uri.data == NULL) {
        return NULL;
    }

    if (uri.len == r->uri.len) {
        ngx_memcpy(uri.data, r->uri.data, uri.len);
    } else {
        ngx_escape_uri(uri.data, r->uri.data, r->uri.len, NGX_ESCAPE_URI);
    }

    size = sizeof(head) - 1
           + uri.len + ngx_escape_html(NULL, uri.data, uri.len)
           + sizeof(head_end) - 1
           + sizeof(tail) - 1
           + 1;

    /*
     * Every property carries its own namespace declaration, so the client's
     * prefixes are never reused: they may be absent or collide with "D".
     */

    for (i = 0; i < properties->nelts; i++) {
        ns = (u_char *) (props[i].namespace ? props[i].namespace
                                            : (const xmlChar *) "");
        len = ngx_strlen(ns);

        size += sizeof(propstat) - 1
                + ngx_strlen(props[i].name)
                + sizeof(xmlns) - 1
                + len + ngx_escape_html(NULL, ns, len)
                + sizeof(propstat_end) - 1;
    }

    buffer = ngx_pnalloc(r->pool, size);
    if (buffer == NULL) {
        return NULL;
    }

    dst = ngx_cpymem(buffer, head, sizeof(head) - 1);
    dst = (u_char *) ngx_escape_html(dst, uri.data, uri.len);
    dst = ngx_cpymem(dst, head_end, sizeof(head_end) - 1);

    for (i = 0; i < properties->nelts; i++) {
        ns = (u_char *) (props[i].namespace ? props[i].namespace
                                            : (const xmlChar *) "");

        dst = ngx_cpymem(dst, propstat, sizeof(propstat) - 1);
        dst = ngx_cpymem(dst, props[i].name, ngx_strlen(props[i].name));
        dst = ngx_cpymem(dst, xmlns, sizeof(xmlns) - 1);
        dst = (u_char *) ngx_escape_html(dst, ns, ngx_strlen(ns));
        dst = ngx_cpymem(dst, propstat_end, sizeof(propstat_end) - 1);
    }

    dst = ngx_cpymem(dst, tail, sizeof(tail) - 1);
    *dst = '\0';

    return (char *) buffer;
}

ngx_int_t
ngx_http_dav_ext_proppatch(ngx_http_request_t *r, char* response)
{
    ngx_buf_t                 *b;
    ngx_int_t                  rc;
    ngx_chain_t                cl;

    b = ngx_create_temp_buf(r->pool, ngx_strlen(response));
    if (b == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    b->last = ngx_cpymem(b->last, response, strlen(response));

    b->last_buf = (r == r->main) ? 1 : 0;
    b->last_in_chain = 1;

    ngx_pfree(r->pool,response);

    cl.buf = b;
    cl.next = NULL;

    r->headers_out.status = 207;
    ngx_str_set(&r->headers_out.status_line, "207 Multi-Status");

    r->headers_out.content_length_n = b->last - b->pos;

    r->headers_out.content_type_len = sizeof("text/xml") - 1;
    ngx_str_set(&r->headers_out.content_type, "text/xml");
    r->headers_out.content_type_lowcase = NULL;

    ngx_str_set(&r->headers_out.charset, "utf-8");

    rc = ngx_http_send_header(r);

    if (rc == NGX_ERROR || rc > NGX_OK || r->header_only) {
        return rc;
    }

    return ngx_http_output_filter(r, &cl);
}

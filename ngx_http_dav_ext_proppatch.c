#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include <libxml/parser.h>
#include "ngx_http_dav_ext_module.h"

#define NGX_HTTP_DAV_EXT_NODE_PROPUPDATE 0x01
#define NGX_HTTP_DAV_EXT_NODE_SET_REMOVE 0x02
#define NGX_HTTP_DAV_EXT_NODE_PROP       0x04
#define NGX_HTTP_DAV_EXT_PROP            0x08

#define INIT_PROP_COUNT 20


typedef struct {
    const xmlChar *namespace;
    const xmlChar *name;
    const xmlChar *value;
    int     value_len;
} ngx_http_dav_ext_propatch_property_t;

typedef struct {
    ngx_http_dav_ext_xml_base_t         base;       /* must be first */
    ngx_int_t                          nodes;
    ngx_http_dav_ext_propatch_property_t *current_property;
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
static void ngx_http_dav_ext_proppatch_invert_node( ngx_http_dav_ext_propatch_xml_ctx_t *xctx,
    const xmlChar* fieldname, const xmlChar * namespace );
static void ngx_http_dav_ext_proppatch_parse_property( void *data,
    const xmlChar* content , int len);
static char *ngx_http_dav_ext_proppatch_create_propstats(ngx_http_request_t *r,
    ngx_array_t* properties);

void ngx_http_dav_ext_proppatch_handler(ngx_http_request_t *r)
{
    ngx_buf_t                            *b;
    ngx_chain_t                          *cl;
    xmlSAXHandler                         sax;
    xmlParserCtxtPtr                      pctx;
    ngx_http_dav_ext_propatch_xml_ctx_t   xctx;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http dav_ext proppatch handler");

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
    sax.characters = ngx_http_dav_ext_proppatch_parse_property;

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

        if (xmlParseChunk(pctx, (const char *) b->pos, b->last - b->pos,
                          b->last_buf)) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "xmlParseChunk() failed");
            xmlFreeParserCtxt(pctx);
            ngx_http_finalize_request(r, NGX_HTTP_BAD_REQUEST);
            return;
        }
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

void ngx_http_dav_ext_proppatch_invert_node(
                            ngx_http_dav_ext_propatch_xml_ctx_t *xctx,
                            const xmlChar* fieldname,
                            const xmlChar* namespace )
{
    if ( (xctx->nodes & NGX_HTTP_DAV_EXT_PROP) && xctx->current_property != NULL
         && ngx_strcmp(xctx->current_property->name,fieldname) != 0 ) {
        return;
    }
    if ( xctx->nodes & NGX_HTTP_DAV_EXT_NODE_PROP && ngx_strcmp(fieldname, "prop") != 0 ) {
      if ( (xctx->nodes & NGX_HTTP_DAV_EXT_PROP) == 0 ) {
        xctx->current_property = ngx_array_push(xctx->properties );
        if (xctx->current_property == NULL) {
            ngx_log_error(NGX_LOG_ERR, xctx->request->connection->log, 0,
                          "ngx_array_push() failed");
            return;
        }
        xctx->current_property->name = fieldname;
        xctx->current_property->namespace = namespace;
        xctx->current_property->value = NULL;
        xctx->current_property->value_len = 0;
      }
      xctx->nodes ^= NGX_HTTP_DAV_EXT_PROP;
    }
    if ( xctx->nodes & NGX_HTTP_DAV_EXT_NODE_SET_REMOVE ) {
      if ( ngx_strcmp(fieldname, "prop") == 0 ){
        xctx->nodes ^= NGX_HTTP_DAV_EXT_NODE_PROP;
      }
    }
    if ( xctx->nodes & NGX_HTTP_DAV_EXT_NODE_PROPUPDATE ) {
      if (ngx_strcmp(fieldname, "set") == 0) {
          xctx->nodes ^= NGX_HTTP_DAV_EXT_NODE_SET_REMOVE;
      }
      else if (ngx_strcmp(fieldname, "remove") == 0) {
          xctx->nodes ^= NGX_HTTP_DAV_EXT_NODE_SET_REMOVE;
      }
    }
    if ( xctx->nodes == 0 || xctx->nodes == NGX_HTTP_DAV_EXT_NODE_PROPUPDATE ) {
      if (ngx_strcmp(fieldname, "propertyupdate") == 0) {
          xctx->nodes ^= NGX_HTTP_DAV_EXT_NODE_PROPUPDATE;
      }
    }
}

void
ngx_http_dav_ext_proppatch_xml_start(void *data, const xmlChar *localname,
    const xmlChar *prefix, const xmlChar *uri, int nb_namespaces,
    const xmlChar **namespaces, int nb_attributes, int nb_defaulted,
    const xmlChar **attributes)
{
    ngx_http_dav_ext_propatch_xml_ctx_t *xctx = data;
    ngx_http_dav_ext_proppatch_invert_node( xctx, localname, uri);
}

void ngx_http_dav_ext_proppatch_parse_property( void *data,
    const xmlChar* content , int len)
{
    u_char                              *copy;
    ngx_http_dav_ext_propatch_xml_ctx_t *xctx = data;

    if (xctx->current_property == NULL) {
        return;
    }

    copy = ngx_pnalloc(xctx->request->pool, len);
    if (copy == NULL) {
        return;
    }

    ngx_memcpy(copy, content, len);
    xctx->current_property->value = copy;
    xctx->current_property->value_len = len;
}

void
ngx_http_dav_ext_proppatch_xml_end(void *data, const xmlChar *localname,
    const xmlChar *prefix, const xmlChar *uri)
{
    ngx_http_dav_ext_propatch_xml_ctx_t *xctx = data;
    ngx_http_dav_ext_proppatch_invert_node( xctx, localname, uri);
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

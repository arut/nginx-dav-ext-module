#ifndef NGX_HTTP_DAV_EXT_MODULE_H
#define NGX_HTTP_DAV_EXT_MODULE_H

#include <ngx_http.h>
#include <libxml/parser.h>

/* common head of the SAX contexts */

typedef struct {
    xmlParserCtxtPtr  pctx;
} ngx_http_dav_ext_xml_base_t;

void ngx_http_dav_ext_proppatch_handler(ngx_http_request_t *r);
ngx_int_t ngx_http_dav_ext_xml_parse(ngx_http_request_t *r, xmlSAXHandler *sax,
    ngx_http_dav_ext_xml_base_t *base, off_t *len);
void ngx_http_dav_ext_xml_doctype(void *data, const xmlChar *name,
    const xmlChar *external_id, const xmlChar *system_id);

#endif /* NGX_HTTP_DAV_EXT_MODULE_H */

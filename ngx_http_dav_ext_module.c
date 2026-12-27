
/*
 * Copyright (C) Roman Arutyunyan
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include <libxml/parser.h>
#include "ngx_http_dav_ext_module.h"


#define NGX_HTTP_DAV_EXT_OFF                      0x10000

#define NGX_HTTP_DAV_EXT_PREALLOCATE              50

/*
 * The list of unknown properties is repeated for every resource in a PROPFIND
 * response, so its size has to be limited.
 */
#define NGX_HTTP_DAV_EXT_MAX_MISSING              16384

/* a lock owner is kept in shared memory */
#define NGX_HTTP_DAV_EXT_MAX_OWNER                4096

#define NGX_HTTP_DAV_EXT_LOCK_LOCKINFO            0x01
#define NGX_HTTP_DAV_EXT_LOCK_SCOPE               0x02
#define NGX_HTTP_DAV_EXT_LOCK_TYPE                0x04
#define NGX_HTTP_DAV_EXT_LOCK_OWNER               0x08
#define NGX_HTTP_DAV_EXT_LOCK_EXCLUSIVE           0x10
#define NGX_HTTP_DAV_EXT_LOCK_SHARED              0x20
#define NGX_HTTP_DAV_EXT_LOCK_WRITE               0x40

#define NGX_HTTP_DAV_EXT_NODE_PROPFIND            0x01
#define NGX_HTTP_DAV_EXT_NODE_PROP                0x02

#define NGX_HTTP_DAV_EXT_PROP_DISPLAYNAME         0x01
#define NGX_HTTP_DAV_EXT_PROP_GETCONTENTLENGTH    0x02
#define NGX_HTTP_DAV_EXT_PROP_GETLASTMODIFIED     0x04
#define NGX_HTTP_DAV_EXT_PROP_RESOURCETYPE        0x08
#define NGX_HTTP_DAV_EXT_PROP_LOCKDISCOVERY       0x10
#define NGX_HTTP_DAV_EXT_PROP_SUPPORTEDLOCK       0x20
#define NGX_HTTP_DAV_EXT_PROP_GETETAG             0x40

#define NGX_HTTP_DAV_EXT_PROP_ALL                 0x7f
#define NGX_HTTP_DAV_EXT_PROP_NAMES               0x80


typedef struct {
    time_t                       expire;
    ngx_str_t                    root;
    ngx_str_t                    owner;      /* XML, may be empty */
    uint32_t                     token;

    unsigned                     infinite:1;
    unsigned                     shared:1;
} ngx_http_dav_ext_lock_info_t;


typedef struct {
    ngx_str_t                    uri;
    ngx_str_t                    name;
    time_t                       mtime;
    off_t                        size;

    ngx_array_t                 *locks;  /* ngx_http_dav_ext_lock_info_t */

    unsigned                     dir:1;
    unsigned                     lock_supported:1;
} ngx_http_dav_ext_entry_t;


typedef struct {
    ngx_http_dav_ext_xml_base_t  base;       /* must be first */
    ngx_uint_t                   nodes;
    ngx_uint_t                   level;
    ngx_uint_t                   props;
    ngx_uint_t                   requested;  /* properties asked for by name */
    ngx_int_t                    error;
    ngx_str_t                    missing;    /* unknown properties, as XML */
    ngx_http_request_t          *request;
} ngx_http_dav_ext_xml_ctx_t;


typedef struct {
    ngx_http_dav_ext_xml_base_t  base;       /* must be first */
    ngx_uint_t                   nodes;
    ngx_uint_t                   level;
    ngx_int_t                    error;
    ngx_str_t                    owner;
    ngx_http_request_t          *request;
} ngx_http_dav_ext_lock_ctx_t;


typedef struct {
    ngx_uint_t                   methods;
    ngx_shm_zone_t              *shm_zone;
} ngx_http_dav_ext_loc_conf_t;


typedef struct {
    ngx_queue_t                  queue;
    uint32_t                     token;
    time_t                       expire;
    unsigned                     infinite:1;
    unsigned                     shared:1;
    size_t                       len;
    size_t                       owner_len;
    u_char                       data[1];  /* uri, owner */
} ngx_http_dav_ext_node_t;


typedef struct {
    ngx_queue_t                  queue;
} ngx_http_dav_ext_lock_sh_t;


typedef struct {
    time_t                       timeout;
    ngx_slab_pool_t             *shpool;
    ngx_http_dav_ext_lock_sh_t  *sh;
} ngx_http_dav_ext_lock_t;


static ngx_int_t ngx_http_dav_ext_precontent_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_dav_ext_strip_uri(ngx_http_request_t *r,
    ngx_str_t *uri);
static ngx_int_t ngx_http_dav_ext_local_uri(ngx_http_request_t *r,
    ngx_str_t *uri);
static ngx_int_t ngx_http_dav_ext_verify_lock(ngx_http_request_t *r,
    ngx_str_t *uri, ngx_array_t *tokens, ngx_uint_t tree,
    ngx_uint_t delete_lock);
static void ngx_http_dav_ext_lock_expire(ngx_http_dav_ext_lock_t *lock);
static ngx_uint_t ngx_http_dav_ext_lock_covers(ngx_http_dav_ext_node_t *node,
    ngx_str_t *uri);
static ngx_uint_t ngx_http_dav_ext_lock_below(ngx_http_dav_ext_node_t *node,
    ngx_str_t *uri, ngx_uint_t infinite);
static ngx_http_dav_ext_node_t *ngx_http_dav_ext_lock_find(
    ngx_http_dav_ext_lock_t *lock, uint32_t token, ngx_str_t *uri);
static ngx_uint_t ngx_http_dav_ext_submitted(ngx_array_t *tokens,
    uint32_t token);

static ngx_int_t ngx_http_dav_ext_content_handler(ngx_http_request_t *r);
static void ngx_http_dav_ext_propfind_handler(ngx_http_request_t *r);
static void ngx_http_dav_ext_propfind_xml_start(void *data,
    const xmlChar *localname, const xmlChar *prefix, const xmlChar *uri,
    int nb_namespaces, const xmlChar **namespaces, int nb_attributes,
    int nb_defaulted, const xmlChar **attributes);
static void ngx_http_dav_ext_propfind_xml_end(void *data,
    const xmlChar *localname, const xmlChar *prefix, const xmlChar *uri);
static void ngx_http_dav_ext_propfind_add_missing(
    ngx_http_dav_ext_xml_ctx_t *xctx, const xmlChar *name, const xmlChar *uri);
static ngx_int_t ngx_http_dav_ext_propfind(ngx_http_request_t *r,
    ngx_http_dav_ext_xml_ctx_t *xctx);
static ngx_int_t ngx_http_dav_ext_set_locks(ngx_http_request_t *r,
    ngx_http_dav_ext_entry_t *entry);
static ngx_int_t ngx_http_dav_ext_propfind_response(ngx_http_request_t *r,
    ngx_array_t *entries, ngx_http_dav_ext_xml_ctx_t *xctx);
static ngx_int_t ngx_http_dav_ext_copy_lock(ngx_http_request_t *r,
    ngx_http_dav_ext_node_t *node, ngx_http_dav_ext_lock_info_t *info);
static void ngx_http_dav_ext_lock_body_handler(ngx_http_request_t *r);
static void ngx_http_dav_ext_lock_xml_start(void *data,
    const xmlChar *localname, const xmlChar *prefix, const xmlChar *uri,
    int nb_namespaces, const xmlChar **namespaces, int nb_attributes,
    int nb_defaulted, const xmlChar **attributes);
static void ngx_http_dav_ext_lock_xml_end(void *data,
    const xmlChar *localname, const xmlChar *prefix, const xmlChar *uri);
static void ngx_http_dav_ext_lock_xml_text(void *data, const xmlChar *text,
    int len);
static void ngx_http_dav_ext_owner_add(ngx_http_dav_ext_lock_ctx_t *lctx,
    const u_char *data, size_t len, ngx_uint_t escape);
static ngx_int_t ngx_http_dav_ext_lock_create(ngx_http_request_t *r,
    ngx_http_dav_ext_lock_ctx_t *lctx);
static ngx_int_t ngx_http_dav_ext_lock_refresh(ngx_http_request_t *r);
static ngx_int_t ngx_http_dav_ext_lock_response(ngx_http_request_t *r,
    ngx_uint_t status, ngx_http_dav_ext_lock_info_t *info,
    ngx_uint_t refresh);
static ngx_int_t ngx_http_dav_ext_unlock_handler(ngx_http_request_t *r);

static ngx_int_t ngx_http_dav_ext_depth(ngx_http_request_t *r,
    ngx_int_t default_depth);
static ngx_table_elt_t *ngx_http_dav_ext_find_header(ngx_http_request_t *r,
    char *name);
static uint32_t ngx_http_dav_ext_parse_token(u_char *p, size_t len);
static uint32_t ngx_http_dav_ext_lock_token(ngx_http_request_t *r);
static ngx_int_t ngx_http_dav_ext_if(ngx_http_request_t *r,
    ngx_array_t *tokens, ngx_uint_t evaluate);
static ngx_uint_t ngx_http_dav_ext_if_token(ngx_http_request_t *r,
    ngx_str_t *uri, uint32_t token);
static ngx_uint_t ngx_http_dav_ext_if_etag(ngx_http_request_t *r,
    ngx_str_t *uri, u_char *data, size_t len);
static ngx_int_t ngx_http_dav_ext_preconditions(ngx_http_request_t *r);
static ngx_uint_t ngx_http_dav_ext_etag_list(ngx_table_elt_t *header,
    ngx_str_t *etag, ngx_uint_t weak);
static ngx_int_t ngx_http_dav_ext_get_etag(ngx_http_request_t *r,
    ngx_str_t *uri, ngx_str_t *etag);
static uintptr_t ngx_http_dav_ext_format_propfind(ngx_http_request_t *r,
    u_char *dst, ngx_http_dav_ext_entry_t *entry,
    ngx_http_dav_ext_xml_ctx_t *xctx);
static uintptr_t ngx_http_dav_ext_format_lockdiscovery(ngx_http_request_t *r,
    u_char *dst, ngx_http_dav_ext_entry_t *entry);
static uintptr_t ngx_http_dav_ext_format_token(u_char *dst, uint32_t token,
    ngx_uint_t brackets);

static ngx_int_t ngx_http_dav_ext_init_zone(ngx_shm_zone_t *shm_zone,
    void *data);
static void *ngx_http_dav_ext_create_loc_conf(ngx_conf_t *cf);
static char *ngx_http_dav_ext_merge_loc_conf(ngx_conf_t *cf, void *parent,
    void *child);
static char *ngx_http_dav_ext_lock_zone(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_dav_ext_lock(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static ngx_int_t ngx_http_dav_ext_init(ngx_conf_t *cf);


static ngx_conf_bitmask_t  ngx_http_dav_ext_methods_mask[] = {
    { ngx_string("off"),      NGX_HTTP_DAV_EXT_OFF },
    { ngx_string("propfind"), NGX_HTTP_PROPFIND    },
    { ngx_string("proppatch"),NGX_HTTP_PROPPATCH   },
    { ngx_string("options"),  NGX_HTTP_OPTIONS     },
    { ngx_string("lock"),     NGX_HTTP_LOCK        },
    { ngx_string("unlock"),   NGX_HTTP_UNLOCK      },
    { ngx_null_string,        0                    }
};


static ngx_command_t  ngx_http_dav_ext_commands[] = {

    { ngx_string("dav_ext_methods"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_1MORE,
      ngx_conf_set_bitmask_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_dav_ext_loc_conf_t, methods),
      &ngx_http_dav_ext_methods_mask },

    { ngx_string("dav_ext_lock_zone"),
      NGX_HTTP_MAIN_CONF|NGX_CONF_TAKE12,
      ngx_http_dav_ext_lock_zone,
      0,
      0,
      NULL },

    { ngx_string("dav_ext_lock"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_dav_ext_lock,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

      ngx_null_command
};


static ngx_http_module_t  ngx_http_dav_ext_module_ctx = {
    NULL,                                  /* preconfiguration */
    ngx_http_dav_ext_init,                 /* postconfiguration */

    NULL,                                  /* create main configuration */
    NULL,                                  /* init main configuration */

    NULL,                                  /* create server configuration */
    NULL,                                  /* merge server configuration */

    ngx_http_dav_ext_create_loc_conf,      /* create location configuration */
    ngx_http_dav_ext_merge_loc_conf,       /* merge location configuration */
};


ngx_module_t  ngx_http_dav_ext_module = {
    NGX_MODULE_V1,
    &ngx_http_dav_ext_module_ctx,          /* module context */
    ngx_http_dav_ext_commands,             /* module directives */
    NGX_HTTP_MODULE,                       /* module type */
    NULL,                                  /* init master */
    NULL,                                  /* init module */
    NULL,                                  /* init process */
    NULL,                                  /* init thread */
    NULL,                                  /* exit thread */
    NULL,                                  /* exit process */
    NULL,                                  /* exit master */
    NGX_MODULE_V1_PADDING
};


static ngx_int_t
ngx_http_dav_ext_precontent_handler(ngx_http_request_t *r)
{
    ngx_str_t                     uri;
    ngx_int_t                     rc;
    ngx_uint_t                    remove;
    ngx_array_t                   tokens;
    ngx_table_elt_t              *dest;
    ngx_http_dav_ext_loc_conf_t  *dlcf;

    if (!(r->method & (NGX_HTTP_PUT|NGX_HTTP_DELETE|NGX_HTTP_MKCOL
                       |NGX_HTTP_COPY|NGX_HTTP_MOVE|NGX_HTTP_PROPPATCH
                       |NGX_HTTP_LOCK)))
    {
        return NGX_DECLINED;
    }

    dlcf = ngx_http_get_module_loc_conf(r, ngx_http_dav_ext_module);

    if (dlcf->shm_zone == NULL
        && !(dlcf->methods & (NGX_HTTP_PROPFIND|NGX_HTTP_PROPPATCH
                              |NGX_HTTP_OPTIONS|NGX_HTTP_LOCK
                              |NGX_HTTP_UNLOCK)))
    {
        return NGX_DECLINED;
    }

    if (r->content_handler) {

        /* e.g. proxy_pass: the resources are not local files */

        return NGX_DECLINED;
    }

    if (ngx_array_init(&tokens, r->pool, 4, sizeof(uint32_t)) != NGX_OK) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    rc = ngx_http_dav_ext_preconditions(r);
    if (rc != NGX_OK) {
        return rc;
    }

    rc = ngx_http_dav_ext_if(r, &tokens, 1);
    if (rc != NGX_OK) {
        return rc;
    }

    if (dlcf->shm_zone == NULL) {
        return NGX_DECLINED;
    }

    if (r->method & (NGX_HTTP_MOVE|NGX_HTTP_COPY)) {
        dest = r->headers_in.destination;
        if (dest == NULL) {
            return NGX_DECLINED;
        }

        uri = dest->value;

        if (ngx_http_dav_ext_local_uri(r, &uri) != NGX_OK) {

            /*
             * Reject rather than skip: declining here would bypass the
             * lock verification for any destination the core dav module
             * still accepts (e.g. due to prefix host matching).
             * Cross-host destinations are not supported anyway and are
             * rejected by the core module as well.
             */

            return NGX_HTTP_BAD_REQUEST;
        }

        /* an existing destination is replaced with everything below it */

        rc = ngx_http_dav_ext_verify_lock(r, &uri, &tokens, 1, 0);
        if (rc != NGX_OK) {
            return rc;
        }
    }

    if (r->method & (NGX_HTTP_PUT|NGX_HTTP_DELETE|NGX_HTTP_MKCOL|NGX_HTTP_MOVE
                     |NGX_HTTP_PROPPATCH))
    {
        remove = (r->method & (NGX_HTTP_DELETE|NGX_HTTP_MOVE)) ? 1 : 0;

        rc = ngx_http_dav_ext_verify_lock(r, &r->uri, &tokens, remove, remove);
        if (rc != NGX_OK) {
            return rc;
        }
    }

    return NGX_DECLINED;
}


static ngx_int_t
ngx_http_dav_ext_strip_uri(ngx_http_request_t *r, ngx_str_t *uri)
{
    u_char  *p, *last, *host;
    size_t   len, prefix;

    if (uri->len == 0) {
        goto failed;
    }

    if (uri->data[0] == '/') {
        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "http dav_ext strip uri:\"%V\" unchanged", uri);
        return NGX_OK;
    }

    len = r->headers_in.server.len;

    if (len == 0) {
        goto failed;
    }

    prefix = sizeof("http://") - 1;

#if (NGX_HTTP_SSL)

    if (r->connection->ssl) {
        prefix = sizeof("https://") - 1;
    }

#endif

    /* make sure the value is long enough before comparing anything */

    if (uri->len < prefix + len) {
        goto failed;
    }

#if (NGX_HTTP_SSL)

    if (r->connection->ssl) {
        if (ngx_strncmp(uri->data, "https://", prefix) != 0) {
            goto failed;
        }

    } else
#endif
    {
        if (ngx_strncmp(uri->data, "http://", prefix) != 0) {
            goto failed;
        }
    }

    host = uri->data + prefix;

    if (ngx_strncasecmp(host, r->headers_in.server.data, len) != 0) {
        goto failed;
    }

    last = uri->data + uri->len;
    p = host + len;

    if (p == last) {
        goto failed;
    }

    if (*p == ':') {

        /* skip an optional port */

        for (p++; p != last && *p >= '0' && *p <= '9'; p++) { /* void */ }
    }

    if (p == last || *p != '/') {

        /*
         * The host must be followed by '/', an optional ":port" or the end
         * of the value; anything else (e.g. "example.com.evil.com") is a
         * different host and must not be treated as a local URI.
         */

        goto failed;
    }

    ngx_log_debug3(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http dav_ext strip uri \"%V\" \"%*s\"",
                   uri, last - p, p);

    uri->data = p;
    uri->len = last - p;

    return NGX_OK;

failed:

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http dav_ext strip uri \"%V\" failed", uri);

    return NGX_DECLINED;
}


/*
 * Converts a "Destination" value or an "If" resource tag to the form
 * of r->uri, which is what locks are stored with.
 */

static ngx_int_t
ngx_http_dav_ext_local_uri(ngx_http_request_t *r, ngx_str_t *uri)
{
    u_char                    *p, *src, *dst, *last;
    ngx_str_t                  args;
    ngx_uint_t                 flags;
    ngx_http_core_srv_conf_t  *cscf;

    if (ngx_http_dav_ext_strip_uri(r, uri) != NGX_OK) {
        return NGX_DECLINED;
    }

    flags = NGX_HTTP_LOG_UNSAFE;
    ngx_str_null(&args);

    if (ngx_http_parse_unsafe_uri(r, uri, &args, &flags) != NGX_OK) {
        return NGX_DECLINED;
    }

    p = ngx_pnalloc(r->pool, uri->len);
    if (p == NULL) {
        return NGX_ERROR;
    }

    cscf = ngx_http_get_module_srv_conf(r, ngx_http_core_module);

    src = uri->data;
    last = src + uri->len;
    dst = p;

    while (src < last) {

        if (dst != p && dst[-1] == '/') {

            if (*src == '/' && cscf->merge_slashes) {
                src++;
                continue;
            }

            if (*src == '.' && (src + 1 == last || src[1] == '/')) {
                src += (src + 1 == last) ? 1 : 2;
                continue;
            }
        }

        *dst++ = *src++;
    }

    uri->data = p;
    uri->len = dst - p;

    return NGX_OK;
}


/*
 * Checks that the client has submitted a token for every lock that protects
 * the uri and, if "tree" is set, everything below it.  For shared locks the
 * token of any of them is enough.
 */

static ngx_int_t
ngx_http_dav_ext_verify_lock(ngx_http_request_t *r, ngx_str_t *uri,
    ngx_array_t *tokens, ngx_uint_t tree, ngx_uint_t delete_lock)
{
    ngx_str_t                     res;
    ngx_queue_t                  *q, *p, *next;
    ngx_http_dav_ext_node_t      *node, *other;
    ngx_http_dav_ext_lock_t      *lock;
    ngx_http_dav_ext_loc_conf_t  *dlcf;

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http dav_ext verify lock \"%V\"", uri);

    dlcf = ngx_http_get_module_loc_conf(r, ngx_http_dav_ext_module);
    lock = dlcf->shm_zone->data;

    ngx_shmtx_lock(&lock->shpool->mutex);

    ngx_http_dav_ext_lock_expire(lock);

    for (q = ngx_queue_head(&lock->sh->queue);
         q != ngx_queue_sentinel(&lock->sh->queue);
         q = ngx_queue_next(q))
    {
        node = (ngx_http_dav_ext_node_t *) q;

        if (ngx_http_dav_ext_lock_covers(node, uri)) {
            res = *uri;

        } else if (tree && ngx_http_dav_ext_lock_below(node, uri, 1)) {
            res.data = node->data;
            res.len = node->len;

        } else {
            continue;
        }

        if (ngx_http_dav_ext_submitted(tokens, node->token)) {
            continue;
        }

        if (node->shared) {
            for (p = ngx_queue_head(&lock->sh->queue);
                 p != ngx_queue_sentinel(&lock->sh->queue);
                 p = ngx_queue_next(p))
            {
                other = (ngx_http_dav_ext_node_t *) p;

                if (ngx_http_dav_ext_submitted(tokens, other->token)
                    && ngx_http_dav_ext_lock_covers(other, &res))
                {
                    break;
                }
            }

            if (p != ngx_queue_sentinel(&lock->sh->queue)) {
                continue;
            }
        }

        ngx_shmtx_unlock(&lock->shpool->mutex);

        return 423; /* Locked */
    }

    /*
     * RFC4918:
     * If a request causes the lock-root of any lock to become an
     * unmapped URL, then the lock MUST also be deleted by that request.
     */

    if (delete_lock) {
        for (q = ngx_queue_head(&lock->sh->queue);
             q != ngx_queue_sentinel(&lock->sh->queue);
             q = next)
        {
            next = ngx_queue_next(q);
            node = (ngx_http_dav_ext_node_t *) q;

            if ((node->len == uri->len
                 && ngx_memcmp(node->data, uri->data, uri->len) == 0)
                || ngx_http_dav_ext_lock_below(node, uri, 1))
            {
                ngx_queue_remove(q);
                ngx_slab_free_locked(lock->shpool, node);
            }
        }
    }

    ngx_shmtx_unlock(&lock->shpool->mutex);

    return NGX_OK;
}


static void
ngx_http_dav_ext_lock_expire(ngx_http_dav_ext_lock_t *lock)
{
    time_t                    now;
    ngx_queue_t              *q, *next;
    ngx_http_dav_ext_node_t  *node;

    now = ngx_time();

    /*
     * Sweep all expired nodes.  The queue is normally ordered by expire
     * time, but do not rely on that: after a reload with a changed
     * "timeout=" value the order may be violated.
     */

    for (q = ngx_queue_head(&lock->sh->queue);
         q != ngx_queue_sentinel(&lock->sh->queue);
         q = next)
    {
        next = ngx_queue_next(q);
        node = (ngx_http_dav_ext_node_t *) q;

        if (node->expire < now) {
            ngx_queue_remove(q);
            ngx_slab_free_locked(lock->shpool, node);
        }
    }
}


/* the uri is the lock root or is protected by a lock on a parent */

static ngx_uint_t
ngx_http_dav_ext_lock_covers(ngx_http_dav_ext_node_t *node, ngx_str_t *uri)
{
    if (uri->len < node->len
        || ngx_memcmp(uri->data, node->data, node->len) != 0)
    {
        return 0;
    }

    if (uri->len == node->len) {
        return 1;
    }

    if (node->data[node->len - 1] != '/') {
        return 0;
    }

    if (!node->infinite
        && ngx_strlchr(uri->data + node->len, uri->data + uri->len - 1, '/'))
    {
        return 0;
    }

    return 1;
}


/* the lock root is below the uri */

static ngx_uint_t
ngx_http_dav_ext_lock_below(ngx_http_dav_ext_node_t *node, ngx_str_t *uri,
    ngx_uint_t infinite)
{
    if (uri->len == 0
        || uri->len >= node->len
        || uri->data[uri->len - 1] != '/'
        || ngx_memcmp(node->data, uri->data, uri->len) != 0)
    {
        return 0;
    }

    if (!infinite
        && ngx_strlchr(node->data + uri->len, node->data + node->len - 1, '/'))
    {
        return 0;
    }

    return 1;
}


static ngx_http_dav_ext_node_t *
ngx_http_dav_ext_lock_find(ngx_http_dav_ext_lock_t *lock, uint32_t token,
    ngx_str_t *uri)
{
    ngx_queue_t              *q;
    ngx_http_dav_ext_node_t  *node;

    ngx_http_dav_ext_lock_expire(lock);

    for (q = ngx_queue_head(&lock->sh->queue);
         q != ngx_queue_sentinel(&lock->sh->queue);
         q = ngx_queue_next(q))
    {
        node = (ngx_http_dav_ext_node_t *) q;

        if (node->token == token && ngx_http_dav_ext_lock_covers(node, uri)) {
            return node;
        }
    }

    return NULL;
}


static ngx_uint_t
ngx_http_dav_ext_submitted(ngx_array_t *tokens, uint32_t token)
{
    uint32_t    *t;
    ngx_uint_t   i;

    t = tokens->elts;

    for (i = 0; i < tokens->nelts; i++) {
        if (t[i] == token) {
            return 1;
        }
    }

    return 0;
}


static ngx_int_t
ngx_http_dav_ext_content_handler(ngx_http_request_t *r)
{
    ngx_int_t                     rc;
    ngx_table_elt_t              *h;
    ngx_http_dav_ext_loc_conf_t  *dlcf;

    dlcf = ngx_http_get_module_loc_conf(r, ngx_http_dav_ext_module);

    if (!(r->method & dlcf->methods)) {
        return NGX_DECLINED;
    }

    switch (r->method) {

    case NGX_HTTP_PROPFIND:

        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "http dav_ext propfind");

        rc = ngx_http_read_client_request_body(r,
                                            ngx_http_dav_ext_propfind_handler);
        if (rc >= NGX_HTTP_SPECIAL_RESPONSE) {
            return rc;
        }

        return NGX_DONE;

    case NGX_HTTP_PROPPATCH:

        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "http dav_ext proppatch");

        rc = ngx_http_read_client_request_body(r,
                                            ngx_http_dav_ext_proppatch_handler);
        if (rc >= NGX_HTTP_SPECIAL_RESPONSE) {
            return rc;
        }

        return NGX_DONE;

    case NGX_HTTP_OPTIONS:

        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "http dav_ext options");

        rc = ngx_http_discard_request_body(r);

        if (rc != NGX_OK) {
            return rc;
        }

        h = ngx_list_push(&r->headers_out.headers);
        if (h == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        ngx_str_set(&h->key, "DAV");
        if ( dlcf->shm_zone ) {
          h->value.len = 3;
          h->value.data = (u_char *) "1,2";
        }
        else {
          h->value.len = 1;
          h->value.data = (u_char *) "1";
        }
        h->hash = 1;

        h = ngx_list_push(&r->headers_out.headers);
        if (h == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        /* XXX */
        ngx_str_set(&h->key, "Allow");

        if (dlcf->methods & NGX_HTTP_PROPPATCH) {
            ngx_str_set(&h->value, "GET,HEAD,PUT,DELETE,MKCOL,COPY,MOVE,"
                                   "PROPFIND,PROPPATCH,OPTIONS,LOCK,UNLOCK");
        } else {
            ngx_str_set(&h->value, "GET,HEAD,PUT,DELETE,MKCOL,COPY,MOVE,"
                                   "PROPFIND,OPTIONS,LOCK,UNLOCK");
        }

        h->hash = 1;

        r->headers_out.status = NGX_HTTP_OK;
        r->headers_out.content_length_n = 0;

        rc = ngx_http_send_header(r);

        if (rc == NGX_ERROR || rc > NGX_OK || r->header_only) {
            return rc;
        }

        return ngx_http_send_special(r, NGX_HTTP_LAST);

    case NGX_HTTP_LOCK:

        if (dlcf->shm_zone == NULL) {
            return NGX_HTTP_NOT_ALLOWED;
        }

        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "http dav_ext lock");

        rc = ngx_http_read_client_request_body(r,
                                           ngx_http_dav_ext_lock_body_handler);
        if (rc >= NGX_HTTP_SPECIAL_RESPONSE) {
            return rc;
        }

        return NGX_DONE;

    case NGX_HTTP_UNLOCK:

        if (dlcf->shm_zone == NULL) {
            return NGX_HTTP_NOT_ALLOWED;
        }

        ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "http dav_ext unlock");

        rc = ngx_http_discard_request_body(r);

        if (rc != NGX_OK) {
            return rc;
        }

        return ngx_http_dav_ext_unlock_handler(r);
    }

    return NGX_DECLINED;
}


/*
 * Parses the request body.  On success the parser is left to be freed by the
 * caller, as it owns the strings passed to the SAX handlers.  An empty body
 * is not an error.
 */

ngx_int_t
ngx_http_dav_ext_xml_parse(ngx_http_request_t *r, xmlSAXHandler *sax,
    ngx_http_dav_ext_xml_base_t *base, off_t *len)
{
    ngx_buf_t    *b;
    ngx_int_t     rc;
    ngx_chain_t  *cl;

    *len = 0;

    sax->initialized = XML_SAX2_MAGIC;
    sax->internalSubset = ngx_http_dav_ext_xml_doctype;

    base->pctx = xmlCreatePushParserCtxt(sax, base, NULL, 0, NULL);
    if (base->pctx == NULL) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "xmlCreatePushParserCtxt() failed");
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    /*
     * Without this libxml2 reports "&" in namespace names as "&#38;".
     * Clients cannot define entities, as DOCTYPE is rejected.
     */

    xmlCtxtUseOptions(base->pctx, XML_PARSE_NOENT|XML_PARSE_NONET);

    for (cl = r->request_body->bufs; cl; cl = cl->next) {
        b = cl->buf;

        if (b->in_file) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "%V client body is in file, "
                          "you may want to increase client_body_buffer_size",
                          &r->method_name);
            rc = NGX_HTTP_REQUEST_ENTITY_TOO_LARGE;
            goto failed;
        }

        if (ngx_buf_special(b)) {
            continue;
        }

        *len += b->last - b->pos;

        if (xmlParseChunk(base->pctx, (const char *) b->pos, b->last - b->pos,
                          0))
        {
            goto invalid;
        }
    }

    if (*len == 0) {
        return NGX_OK;
    }

    /* also detects truncated bodies and invalid namespace declarations */

    if (xmlParseChunk(base->pctx, NULL, 0, 1) || !base->pctx->nsWellFormed) {
        goto invalid;
    }

    return NGX_OK;

invalid:

    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                  "%V client body is not well-formed XML", &r->method_name);

    rc = NGX_HTTP_BAD_REQUEST;

failed:

    xmlFreeParserCtxt(base->pctx);
    base->pctx = NULL;

    return rc;
}


static void
ngx_http_dav_ext_propfind_handler(ngx_http_request_t *r)
{
    off_t                        len;
    ngx_int_t                    rc;
    xmlSAXHandler                sax;
    ngx_http_dav_ext_xml_ctx_t   xctx;

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http dav_ext propfind handler");

    ngx_memzero(&xctx, sizeof(ngx_http_dav_ext_xml_ctx_t));
    xctx.request = r;

    ngx_memzero(&sax, sizeof(xmlSAXHandler));
    sax.startElementNs = ngx_http_dav_ext_propfind_xml_start;
    sax.endElementNs = ngx_http_dav_ext_propfind_xml_end;

    rc = ngx_http_dav_ext_xml_parse(r, &sax, &xctx.base, &len);
    if (rc != NGX_OK) {
        ngx_http_finalize_request(r, rc);
        return;
    }

    xmlFreeParserCtxt(xctx.base.pctx);

    if (xctx.error) {
        ngx_http_finalize_request(r, xctx.error);
        return;
    }

    if (len == 0) {

        /*
         * RFC4918:
         * An empty PROPFIND request body MUST be treated as if it were
         * an 'allprop' request.
         */

        xctx.props = NGX_HTTP_DAV_EXT_PROP_ALL;
    }

    ngx_http_finalize_request(r, ngx_http_dav_ext_propfind(r, &xctx));
}


/*
 * WebDAV requests have no use for a DTD.  Rejecting it rules out entity
 * definitions, for which libxml2 would also allocate a document that
 * xmlFreeParserCtxt() does not free.
 */

void
ngx_http_dav_ext_xml_doctype(void *data, const xmlChar *name,
    const xmlChar *external_id, const xmlChar *system_id)
{
    ngx_http_dav_ext_xml_base_t *base = data;

    xmlStopParser(base->pctx);
}


static void
ngx_http_dav_ext_propfind_xml_start(void *data, const xmlChar *localname,
    const xmlChar *prefix, const xmlChar *uri, int nb_namespaces,
    const xmlChar **namespaces, int nb_attributes, int nb_defaulted,
    const xmlChar **attributes)
{
    ngx_http_dav_ext_xml_ctx_t *xctx = data;

    ngx_uint_t  i;

    static struct {
        char        *name;
        ngx_uint_t   prop;
    } known[] = {
        { "displayname",      NGX_HTTP_DAV_EXT_PROP_DISPLAYNAME },
        { "getcontentlength", NGX_HTTP_DAV_EXT_PROP_GETCONTENTLENGTH },
        { "getlastmodified",  NGX_HTTP_DAV_EXT_PROP_GETLASTMODIFIED },
        { "getetag",          NGX_HTTP_DAV_EXT_PROP_GETETAG },
        { "resourcetype",     NGX_HTTP_DAV_EXT_PROP_RESOURCETYPE },
        { "lockdiscovery",    NGX_HTTP_DAV_EXT_PROP_LOCKDISCOVERY },
        { "supportedlock",    NGX_HTTP_DAV_EXT_PROP_SUPPORTEDLOCK },
        { NULL, 0 }
    };

    switch (++xctx->level) {

    case 1:
        if (ngx_strcmp(localname, "propfind") == 0) {
            xctx->nodes |= NGX_HTTP_DAV_EXT_NODE_PROPFIND;
        }

        return;

    case 2:
        if (!(xctx->nodes & NGX_HTTP_DAV_EXT_NODE_PROPFIND)) {
            return;
        }

        if (ngx_strcmp(localname, "prop") == 0
            || ngx_strcmp(localname, "include") == 0)
        {
            xctx->nodes |= NGX_HTTP_DAV_EXT_NODE_PROP;

        } else if (ngx_strcmp(localname, "propname") == 0) {
            xctx->props |= NGX_HTTP_DAV_EXT_PROP_NAMES;

        } else if (ngx_strcmp(localname, "allprop") == 0) {
            xctx->props |= NGX_HTTP_DAV_EXT_PROP_ALL;
        }

        return;

    case 3:
        if (!(xctx->nodes & NGX_HTTP_DAV_EXT_NODE_PROP)) {
            return;
        }

        break;

    default:
        return;
    }

    /* a property name */

    if (uri && ngx_strcmp(uri, "DAV:") == 0) {
        for (i = 0; known[i].name; i++) {
            if (ngx_strcmp(localname, known[i].name) == 0) {
                xctx->props |= known[i].prop;
                xctx->requested |= known[i].prop;
                return;
            }
        }
    }

    ngx_http_dav_ext_propfind_add_missing(xctx, localname, uri);
}


static void
ngx_http_dav_ext_propfind_xml_end(void *data, const xmlChar *localname,
    const xmlChar *prefix, const xmlChar *uri)
{
    ngx_http_dav_ext_xml_ctx_t *xctx = data;

    if (xctx->level-- == 2) {
        xctx->nodes &= ~NGX_HTTP_DAV_EXT_NODE_PROP;
    }
}


static void
ngx_http_dav_ext_propfind_add_missing(ngx_http_dav_ext_xml_ctx_t *xctx,
    const xmlChar *name, const xmlChar *uri)
{
    size_t   len, name_len, ns_len;
    u_char  *p, *ns;

    if (xctx->error) {
        return;
    }

    /* the strings belong to the XML parser and must be copied */

    if (xctx->missing.data == NULL) {
        xctx->missing.data = ngx_pnalloc(xctx->request->pool,
                                         NGX_HTTP_DAV_EXT_MAX_MISSING);
        if (xctx->missing.data == NULL) {
            xctx->error = NGX_HTTP_INTERNAL_SERVER_ERROR;
            return;
        }
    }

    ns = (u_char *) (uri ? uri : (const xmlChar *) "");
    ns_len = ngx_strlen(ns);
    name_len = ngx_strlen(name);

    len = sizeof("< xmlns=\"\"/>\n") - 1
          + name_len + ns_len + ngx_escape_html(NULL, ns, ns_len);

    if (len > NGX_HTTP_DAV_EXT_MAX_MISSING - xctx->missing.len) {
        ngx_log_error(NGX_LOG_ERR, xctx->request->connection->log, 0,
                      "too many unknown properties in PROPFIND request");
        xctx->error = NGX_HTTP_REQUEST_ENTITY_TOO_LARGE;
        return;
    }

    p = xctx->missing.data + xctx->missing.len;

    *p++ = '<';
    p = ngx_cpymem(p, name, name_len);
    p = ngx_cpymem(p, " xmlns=\"", sizeof(" xmlns=\"") - 1);
    p = (u_char *) ngx_escape_html(p, ns, ns_len);
    p = ngx_cpymem(p, "\"/>\n", sizeof("\"/>\n") - 1);

    xctx->missing.len = p - xctx->missing.data;
}


static ngx_int_t
ngx_http_dav_ext_propfind(ngx_http_request_t *r,
    ngx_http_dav_ext_xml_ctx_t *xctx)
{
    size_t                     root, allocated;
    u_char                    *p, *last, *filename;
    ngx_int_t                  rc;
    ngx_err_t                  err;
    ngx_str_t                  path, name;
    ngx_dir_t                  dir;
    ngx_uint_t                 depth;
    ngx_array_t                entries;
    ngx_file_info_t            fi;
    ngx_http_dav_ext_entry_t  *entry;

    if (ngx_array_init(&entries, r->pool, 40, sizeof(ngx_http_dav_ext_entry_t))
        != NGX_OK)
    {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    rc = ngx_http_dav_ext_depth(r, 0);

    if (rc == NGX_ERROR) {
        return NGX_HTTP_BAD_REQUEST;
    }

    if (rc == NGX_MAX_INT_T_VALUE) {

        /*
         * RFC4918:
         * 403 Forbidden -  A server MAY reject PROPFIND requests on
         * collections with depth header of "Infinity", in which case
         * it SHOULD use this error with the precondition code
         * 'propfind-finite-depth' inside the error body.
         */

        return NGX_HTTP_FORBIDDEN;
    }

    depth = rc;

    last = ngx_http_map_uri_to_path(r, &path, &root,
                                    NGX_HTTP_DAV_EXT_PREALLOCATE);
    if (last == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    allocated = path.len;
    path.len = last - path.data;

    if (path.len > 1 && path.data[path.len - 1] == '/') {
        path.len--;

    } else {
        last++;
    }

    path.data[path.len] = '\0';

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http dav_ext propfind path: \"%s\"", path.data);

    if (ngx_file_info(path.data, &fi) == NGX_FILE_ERROR) {
        return NGX_HTTP_NOT_FOUND;
    }

    if (r->uri.len < 2) {
        name = r->uri;

    } else {
        name.data = &r->uri.data[r->uri.len - 1];
        name.len = (name.data[0] == '/') ? 0 : 1;

        while (name.data != r->uri.data) {
            p = name.data - 1;
            if (*p == '/') {
                break;
            }

            name.data--;
            name.len++;
        }
    }

    entry = ngx_array_push(&entries);
    if (entry == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    ngx_memzero(entry, sizeof(ngx_http_dav_ext_entry_t));

    entry->uri = r->uri;
    entry->name = name;
    entry->dir = ngx_is_dir(&fi);
    entry->mtime = ngx_file_mtime(&fi);
    entry->size = ngx_file_size(&fi);

    if (ngx_http_dav_ext_set_locks(r, entry) != NGX_OK) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http dav_ext propfind name:\"%V\", uri:\"%V\"",
                   &entry->name, &entry->uri);

    if (depth == 0 || !entry->dir) {
        return ngx_http_dav_ext_propfind_response(r, &entries, xctx);
    }

    if (ngx_open_dir(&path, &dir) == NGX_ERROR) {
        ngx_log_error(NGX_LOG_CRIT, r->connection->log, ngx_errno,
                      ngx_open_dir_n " \"%s\" failed", path.data);
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    rc = NGX_OK;

    filename = path.data;
    filename[path.len] = '/';

    for ( ;; ) {
        ngx_set_errno(0);

        if (ngx_read_dir(&dir) == NGX_ERROR) {
            err = ngx_errno;

            if (err != NGX_ENOMOREFILES) {
                ngx_log_error(NGX_LOG_CRIT, r->connection->log, err,
                              ngx_read_dir_n " \"%V\" failed", &path);
                rc = NGX_HTTP_INTERNAL_SERVER_ERROR;
            }

            break;
        }

        name.len = ngx_de_namelen(&dir);
        name.data = ngx_de_name(&dir);

        if (name.data[0] == '.') {
            continue;
        }

        ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "http dav_ext propfind child path: \"%s\"", name.data);

        entry = ngx_array_push(&entries);
        if (entry == NULL) {
            rc = NGX_HTTP_INTERNAL_SERVER_ERROR;
            break;
        }

        ngx_memzero(entry, sizeof(ngx_http_dav_ext_entry_t));

        if (!dir.valid_info) {

            if (path.len + 1 + name.len + 1 > allocated) {
                allocated = path.len + 1 + name.len + 1
                            + NGX_HTTP_DAV_EXT_PREALLOCATE;

                filename = ngx_pnalloc(r->pool, allocated);
                if (filename == NULL) {
                    rc = NGX_HTTP_INTERNAL_SERVER_ERROR;
                    break;
                }

                last = ngx_cpystrn(filename, path.data, path.len + 1);
                *last++ = '/';
            }

            ngx_cpystrn(last, name.data, name.len + 1);

            if (ngx_de_info(filename, &dir) == NGX_FILE_ERROR) {
                ngx_log_error(NGX_LOG_CRIT, r->connection->log, ngx_errno,
                              ngx_de_info_n " \"%s\" failed", filename);
                rc = NGX_HTTP_INTERNAL_SERVER_ERROR;
                break;
            }
        }

        p = ngx_pnalloc(r->pool, name.len);
        if (p == NULL) {
            rc = NGX_HTTP_INTERNAL_SERVER_ERROR;
            break;
        }

        ngx_memcpy(p, name.data, name.len);
        entry->name.data = p;
        entry->name.len = name.len;

        p = ngx_pnalloc(r->pool, r->uri.len + 1 + name.len + 1);
        if (p == NULL) {
            rc = NGX_HTTP_INTERNAL_SERVER_ERROR;
            break;
        }

        entry->uri.data = p;

        p = ngx_cpymem(p, r->uri.data, r->uri.len);
        if (r->uri.len && r->uri.data[r->uri.len - 1] != '/') {
            *p++ = '/';
        }

        p = ngx_cpymem(p, name.data, name.len);
        if (ngx_de_is_dir(&dir)) {
            *p++ = '/';
        }

        entry->uri.len = p - entry->uri.data;
        entry->dir = ngx_de_is_dir(&dir);
        entry->mtime = ngx_de_mtime(&dir);
        entry->size = ngx_de_size(&dir);

        if (ngx_http_dav_ext_set_locks(r, entry) != NGX_OK) {
            rc = NGX_HTTP_INTERNAL_SERVER_ERROR;
            break;
        }

        ngx_log_debug2(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                       "http dav_ext propfind child name:\"%V\", uri:\"%V\"",
                       &entry->name, &entry->uri);
    }

    if (ngx_close_dir(&dir) == NGX_ERROR) {
        ngx_log_error(NGX_LOG_ALERT, r->connection->log, ngx_errno,
                      ngx_close_dir_n " \"%V\" failed", &path);
    }

    if (rc != NGX_OK) {
        return rc;
    }

    return ngx_http_dav_ext_propfind_response(r, &entries, xctx);
}


static ngx_int_t
ngx_http_dav_ext_set_locks(ngx_http_request_t *r,
    ngx_http_dav_ext_entry_t *entry)
{
    ngx_queue_t                   *q;
    ngx_http_dav_ext_node_t       *node;
    ngx_http_dav_ext_lock_t       *lock;
    ngx_http_dav_ext_loc_conf_t   *dlcf;
    ngx_http_dav_ext_lock_info_t  *info;

    dlcf = ngx_http_get_module_loc_conf(r, ngx_http_dav_ext_module);

    if (dlcf->shm_zone == NULL) {
        entry->lock_supported = 0;
        return NGX_OK;
    }

    entry->lock_supported = 1;

    lock = dlcf->shm_zone->data;

    ngx_shmtx_lock(&lock->shpool->mutex);

    ngx_http_dav_ext_lock_expire(lock);

    for (q = ngx_queue_head(&lock->sh->queue);
         q != ngx_queue_sentinel(&lock->sh->queue);
         q = ngx_queue_next(q))
    {
        node = (ngx_http_dav_ext_node_t *) q;

        if (!ngx_http_dav_ext_lock_covers(node, &entry->uri)) {
            continue;
        }

        if (entry->locks == NULL) {
            entry->locks = ngx_array_create(r->pool, 1,
                                        sizeof(ngx_http_dav_ext_lock_info_t));
            if (entry->locks == NULL) {
                goto failed;
            }
        }

        info = ngx_array_push(entry->locks);
        if (info == NULL) {
            goto failed;
        }

        if (ngx_http_dav_ext_copy_lock(r, node, info) != NGX_OK) {
            goto failed;
        }
    }

    ngx_shmtx_unlock(&lock->shpool->mutex);

    return NGX_OK;

failed:

    ngx_shmtx_unlock(&lock->shpool->mutex);

    return NGX_ERROR;
}


static ngx_int_t
ngx_http_dav_ext_copy_lock(ngx_http_request_t *r,
    ngx_http_dav_ext_node_t *node, ngx_http_dav_ext_lock_info_t *info)
{
    u_char  *p;

    p = ngx_pnalloc(r->pool, node->len + node->owner_len);
    if (p == NULL) {
        return NGX_ERROR;
    }

    ngx_memcpy(p, node->data, node->len + node->owner_len);

    info->root.data = p;
    info->root.len = node->len;
    info->owner.data = p + node->len;
    info->owner.len = node->owner_len;
    info->expire = node->expire;
    info->token = node->token;
    info->infinite = node->infinite;
    info->shared = node->shared;

    return NGX_OK;
}


static ngx_int_t
ngx_http_dav_ext_propfind_response(ngx_http_request_t *r, ngx_array_t *entries,
    ngx_http_dav_ext_xml_ctx_t *xctx)
{
    size_t                     len;
    u_char                    *p;
    uintptr_t                  escape;
    ngx_buf_t                 *b;
    ngx_int_t                  rc;
    ngx_uint_t                 n;
    ngx_chain_t                cl;
    ngx_http_dav_ext_entry_t  *entry;

    static u_char head[] =
        "<?xml version=\"1.0\" encoding=\"utf-8\" ?>\n"
        "<D:multistatus xmlns:D=\"DAV:\">\n";

    static u_char tail[] =
        "</D:multistatus>\n";

    entry = entries->elts;

    for (n = 0; n < entries->nelts; n++) {
        escape = 2 * ngx_escape_uri(NULL, entry[n].uri.data, entry[n].uri.len,
                                    NGX_ESCAPE_URI);
        if (escape == 0) {
            continue;
        }

        p = ngx_pnalloc(r->pool, entry[n].uri.len + escape);
        if (p == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }

        entry[n].uri.len = (u_char *) ngx_escape_uri(p, entry[n].uri.data,
                                                     entry[n].uri.len,
                                                     NGX_ESCAPE_URI)
                           - p;
        entry[n].uri.data = p;
    }

    len = sizeof(head) - 1 + sizeof(tail) - 1;

    for (n = 0; n < entries->nelts; n++) {
        len += ngx_http_dav_ext_format_propfind(r, NULL, &entry[n], xctx);
    }

    b = ngx_create_temp_buf(r->pool, len);
    if (b == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    b->last = ngx_cpymem(b->last, head, sizeof(head) - 1);

    for (n = 0; n < entries->nelts; n++) {
        b->last = (u_char *) ngx_http_dav_ext_format_propfind(r, b->last,
                                                              &entry[n], xctx);
    }

    b->last = ngx_cpymem(b->last, tail, sizeof(tail) - 1);

    b->last_buf = (r == r->main) ? 1 : 0;
    b->last_in_chain = 1;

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


static void
ngx_http_dav_ext_lock_body_handler(ngx_http_request_t *r)
{
    off_t                         len;
    ngx_int_t                     rc;
    ngx_uint_t                    scope;
    xmlSAXHandler                 sax;
    ngx_http_dav_ext_lock_ctx_t   lctx;

    ngx_memzero(&lctx, sizeof(ngx_http_dav_ext_lock_ctx_t));
    lctx.request = r;

    ngx_memzero(&sax, sizeof(xmlSAXHandler));
    sax.startElementNs = ngx_http_dav_ext_lock_xml_start;
    sax.endElementNs = ngx_http_dav_ext_lock_xml_end;
    sax.characters = ngx_http_dav_ext_lock_xml_text;
    sax.ignorableWhitespace = ngx_http_dav_ext_lock_xml_text;

    rc = ngx_http_dav_ext_xml_parse(r, &sax, &lctx.base, &len);
    if (rc != NGX_OK) {
        ngx_http_finalize_request(r, rc);
        return;
    }

    xmlFreeParserCtxt(lctx.base.pctx);

    if (lctx.error) {
        ngx_http_finalize_request(r, lctx.error);
        return;
    }

    if (len == 0) {
        ngx_http_finalize_request(r, ngx_http_dav_ext_lock_refresh(r));
        return;
    }

    scope = lctx.nodes & (NGX_HTTP_DAV_EXT_LOCK_EXCLUSIVE
                          |NGX_HTTP_DAV_EXT_LOCK_SHARED);

    if (!(lctx.nodes & NGX_HTTP_DAV_EXT_LOCK_WRITE)
        || (scope != NGX_HTTP_DAV_EXT_LOCK_EXCLUSIVE
            && scope != NGX_HTTP_DAV_EXT_LOCK_SHARED))
    {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "client requested unsupported lock scope or type");
        ngx_http_finalize_request(r, 422 /* Unprocessable Entity */);
        return;
    }

    ngx_http_finalize_request(r, ngx_http_dav_ext_lock_create(r, &lctx));
}


static void
ngx_http_dav_ext_lock_xml_start(void *data, const xmlChar *localname,
    const xmlChar *prefix, const xmlChar *uri, int nb_namespaces,
    const xmlChar **namespaces, int nb_attributes, int nb_defaulted,
    const xmlChar **attributes)
{
    ngx_http_dav_ext_lock_ctx_t *lctx = data;

    int          i;
    u_char       buf[sizeof(" xmlns:a=\"") + NGX_INT_T_LEN], *p;
    ngx_uint_t   dav, xml;

    dav = (uri != NULL && ngx_strcmp(uri, "DAV:") == 0);

    lctx->level++;

    if (lctx->level == 1) {
        if (!dav || ngx_strcmp(localname, "lockinfo") != 0) {
            ngx_log_error(NGX_LOG_ERR, lctx->request->connection->log, 0,
                          "LOCK root element is not DAV:lockinfo");
            lctx->error = NGX_HTTP_BAD_REQUEST;
        }

        return;
    }

    if (lctx->level == 2) {
        if (!dav) {
            return;
        }

        if (ngx_strcmp(localname, "lockscope") == 0) {
            lctx->nodes |= NGX_HTTP_DAV_EXT_LOCK_SCOPE;
            return;
        }

        if (ngx_strcmp(localname, "locktype") == 0) {
            lctx->nodes |= NGX_HTTP_DAV_EXT_LOCK_TYPE;
            return;
        }

        if (ngx_strcmp(localname, "owner") != 0 || lctx->owner.len) {
            return;
        }

        lctx->nodes |= NGX_HTTP_DAV_EXT_LOCK_OWNER;

        ngx_http_dav_ext_owner_add(lctx, (u_char *) "<D:owner", 8, 0);

    } else if (lctx->nodes & NGX_HTTP_DAV_EXT_LOCK_OWNER) {

        /* namespaces are declared in place, client prefixes are not kept */

        ngx_http_dav_ext_owner_add(lctx, (u_char *) "<", 1, 0);
        ngx_http_dav_ext_owner_add(lctx, localname, ngx_strlen(localname), 0);
        ngx_http_dav_ext_owner_add(lctx, (u_char *) " xmlns=\"", 8, 0);

        if (uri) {
            ngx_http_dav_ext_owner_add(lctx, uri, ngx_strlen(uri), 1);
        }

        ngx_http_dav_ext_owner_add(lctx, (u_char *) "\"", 1, 0);

    } else {

        if (lctx->level == 3 && dav) {
            if (lctx->nodes & NGX_HTTP_DAV_EXT_LOCK_SCOPE) {
                if (ngx_strcmp(localname, "exclusive") == 0) {
                    lctx->nodes |= NGX_HTTP_DAV_EXT_LOCK_EXCLUSIVE;

                } else if (ngx_strcmp(localname, "shared") == 0) {
                    lctx->nodes |= NGX_HTTP_DAV_EXT_LOCK_SHARED;
                }

            } else if ((lctx->nodes & NGX_HTTP_DAV_EXT_LOCK_TYPE)
                       && ngx_strcmp(localname, "write") == 0)
            {
                lctx->nodes |= NGX_HTTP_DAV_EXT_LOCK_WRITE;
            }
        }

        return;
    }

    /* attributes: localname, prefix, uri, value, end */

    for (i = 0; i < nb_attributes; i++, attributes += 5) {

        xml = (attributes[1] && ngx_strcmp(attributes[1], "xml") == 0);

        if (xml) {
            ngx_http_dav_ext_owner_add(lctx, (u_char *) " xml:", 5, 0);

        } else if (attributes[2]) {
            p = ngx_sprintf(buf, " xmlns:a%d=\"", i);
            ngx_http_dav_ext_owner_add(lctx, buf, p - buf, 0);
            ngx_http_dav_ext_owner_add(lctx, attributes[2],
                                       ngx_strlen(attributes[2]), 1);

            p = ngx_sprintf(buf, "\" a%d:", i);
            ngx_http_dav_ext_owner_add(lctx, buf, p - buf, 0);

        } else {
            ngx_http_dav_ext_owner_add(lctx, (u_char *) " ", 1, 0);
        }

        ngx_http_dav_ext_owner_add(lctx, attributes[0],
                                   ngx_strlen(attributes[0]), 0);
        ngx_http_dav_ext_owner_add(lctx, (u_char *) "=\"", 2, 0);
        ngx_http_dav_ext_owner_add(lctx, attributes[3],
                                   attributes[4] - attributes[3], 1);
        ngx_http_dav_ext_owner_add(lctx, (u_char *) "\"", 1, 0);
    }

    ngx_http_dav_ext_owner_add(lctx, (u_char *) ">", 1, 0);
}


static void
ngx_http_dav_ext_lock_xml_end(void *data, const xmlChar *localname,
    const xmlChar *prefix, const xmlChar *uri)
{
    ngx_http_dav_ext_lock_ctx_t *lctx = data;

    if (lctx->nodes & NGX_HTTP_DAV_EXT_LOCK_OWNER) {

        if (lctx->level == 2) {
            ngx_http_dav_ext_owner_add(lctx, (u_char *) "</D:owner>\n", 11, 0);

        } else {
            ngx_http_dav_ext_owner_add(lctx, (u_char *) "</", 2, 0);
            ngx_http_dav_ext_owner_add(lctx, localname, ngx_strlen(localname),
                                       0);
            ngx_http_dav_ext_owner_add(lctx, (u_char *) ">", 1, 0);
        }
    }

    if (lctx->level-- == 2) {
        lctx->nodes &= ~(NGX_HTTP_DAV_EXT_LOCK_SCOPE
                         |NGX_HTTP_DAV_EXT_LOCK_TYPE
                         |NGX_HTTP_DAV_EXT_LOCK_OWNER);
    }
}


static void
ngx_http_dav_ext_lock_xml_text(void *data, const xmlChar *text, int len)
{
    ngx_http_dav_ext_lock_ctx_t *lctx = data;

    if (lctx->nodes & NGX_HTTP_DAV_EXT_LOCK_OWNER) {
        ngx_http_dav_ext_owner_add(lctx, text, len, 1);
    }
}


static void
ngx_http_dav_ext_owner_add(ngx_http_dav_ext_lock_ctx_t *lctx,
    const u_char *data, size_t len, ngx_uint_t escape)
{
    size_t   n;
    u_char  *p;

    if (lctx->error) {
        return;
    }

    if (lctx->owner.data == NULL) {
        lctx->owner.data = ngx_pnalloc(lctx->request->pool,
                                       NGX_HTTP_DAV_EXT_MAX_OWNER);
        if (lctx->owner.data == NULL) {
            lctx->error = NGX_HTTP_INTERNAL_SERVER_ERROR;
            return;
        }
    }

    n = len;

    if (escape) {
        n += ngx_escape_html(NULL, (u_char *) data, len);
    }

    if (n > NGX_HTTP_DAV_EXT_MAX_OWNER - lctx->owner.len) {
        ngx_log_error(NGX_LOG_ERR, lctx->request->connection->log, 0,
                      "too large owner in LOCK request");
        lctx->error = NGX_HTTP_REQUEST_ENTITY_TOO_LARGE;
        return;
    }

    p = lctx->owner.data + lctx->owner.len;

    if (escape) {
        (void) ngx_escape_html(p, (u_char *) data, len);

    } else {
        ngx_memcpy(p, data, len);
    }

    lctx->owner.len += n;
}


static ngx_int_t
ngx_http_dav_ext_lock_create(ngx_http_request_t *r,
    ngx_http_dav_ext_lock_ctx_t *lctx)
{
    size_t                         n, root;
    uint32_t                       token;
    ngx_fd_t                       fd;
    ngx_int_t                      rc, depth;
    ngx_str_t                      path;
    ngx_uint_t                     status, shared;
    ngx_queue_t                   *q;
    ngx_file_info_t                fi;
    ngx_http_dav_ext_lock_t       *lock;
    ngx_http_dav_ext_node_t       *node;
    ngx_http_dav_ext_loc_conf_t   *dlcf;
    ngx_http_dav_ext_lock_info_t   info;

    if (r->uri.len == 0) {
        return NGX_HTTP_BAD_REQUEST;
    }

    dlcf = ngx_http_get_module_loc_conf(r, ngx_http_dav_ext_module);
    lock = dlcf->shm_zone->data;

    /*
     * RFC4918:
     * If no Depth header is submitted on a LOCK request, then the request
     * MUST act as if a "Depth:infinity" had been submitted.
     */

    depth = ngx_http_dav_ext_depth(r, NGX_MAX_INT_T_VALUE);

    if (depth == NGX_ERROR || depth == 1) {

        /*
         * RFC4918:
         * Values other than 0 or infinity MUST NOT be used with the Depth
         * header on a LOCK method.
         */

        return NGX_HTTP_BAD_REQUEST;
    }

    shared = (lctx->nodes & NGX_HTTP_DAV_EXT_LOCK_SHARED) ? 1 : 0;

    do {
        token = ngx_random();
    } while (token == 0);

    ngx_shmtx_lock(&lock->shpool->mutex);

    ngx_http_dav_ext_lock_expire(lock);

    for (q = ngx_queue_head(&lock->sh->queue);
         q != ngx_queue_sentinel(&lock->sh->queue);
         q = ngx_queue_next(q))
    {
        node = (ngx_http_dav_ext_node_t *) q;

        /* only shared locks are compatible with each other */

        if (shared && node->shared) {
            continue;
        }

        if (ngx_http_dav_ext_lock_covers(node, &r->uri)
            || ngx_http_dav_ext_lock_below(node, &r->uri, depth ? 1 : 0))
        {
            ngx_shmtx_unlock(&lock->shpool->mutex);
            return 423; /* Locked */
        }
    }

    n = offsetof(ngx_http_dav_ext_node_t, data) + r->uri.len + lctx->owner.len;

    node = ngx_slab_alloc_locked(lock->shpool, n);
    if (node == NULL) {
        ngx_shmtx_unlock(&lock->shpool->mutex);
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    node->token = token;
    node->expire = ngx_time() + lock->timeout;
    node->infinite = depth ? 1 : 0;
    node->shared = shared;
    node->len = r->uri.len;
    node->owner_len = lctx->owner.len;

    ngx_memcpy(node->data, r->uri.data, r->uri.len);

    if (lctx->owner.len) {
        ngx_memcpy(node->data + r->uri.len, lctx->owner.data, lctx->owner.len);
    }

    ngx_queue_insert_tail(&lock->sh->queue, &node->queue);

    rc = ngx_http_dav_ext_copy_lock(r, node, &info);

    ngx_shmtx_unlock(&lock->shpool->mutex);

    if (rc != NGX_OK) {
        rc = NGX_HTTP_INTERNAL_SERVER_ERROR;
        goto rollback;
    }

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http dav_ext add lock");

    if (ngx_http_map_uri_to_path(r, &path, &root, 0) == NULL) {
        rc = NGX_HTTP_INTERNAL_SERVER_ERROR;
        goto rollback;
    }

    status = NGX_HTTP_OK;

    if (ngx_file_info(path.data, &fi) == NGX_FILE_ERROR) {

        /*
         * RFC4918:
         * A successful lock request to an unmapped URL MUST result in the
         * creation of a locked (non-collection) resource with empty content.
         */

        fd = ngx_open_file(path.data, NGX_FILE_RDONLY, NGX_FILE_CREATE_OR_OPEN,
                           NGX_FILE_DEFAULT_ACCESS);

        if (fd == NGX_INVALID_FILE) {

            /*
             * RFC4918:
             * 409 (Conflict) - A resource cannot be created at the destination
             * until one or more intermediate collections have been created.
             * The server MUST NOT create those intermediate collections
             * automatically.
             */

            ngx_log_error(NGX_LOG_ERR, r->connection->log, ngx_errno,
                          ngx_open_file_n " \"%s\" failed", path.data);
            rc = NGX_HTTP_CONFLICT;
            goto rollback;
        }

        if (ngx_close_file(fd) == NGX_FILE_ERROR) {
            ngx_log_error(NGX_LOG_ALERT, r->connection->log, ngx_errno,
                          ngx_close_file_n " \"%s\" failed", path.data);
            rc = NGX_HTTP_INTERNAL_SERVER_ERROR;
            goto rollback;
        }

        status = NGX_HTTP_CREATED;
    }

    return ngx_http_dav_ext_lock_response(r, status, &info, 0);

rollback:

    /*
     * Remove the lock again, so a failed LOCK request never leaves it behind.
     * It is looked up, as another process may have removed it meanwhile.
     */

    ngx_shmtx_lock(&lock->shpool->mutex);

    node = ngx_http_dav_ext_lock_find(lock, token, &r->uri);

    if (node) {
        ngx_queue_remove(&node->queue);
        ngx_slab_free_locked(lock->shpool, node);
    }

    ngx_shmtx_unlock(&lock->shpool->mutex);

    return rc;
}


/*
 * RFC4918, 9.10.2:
 * A lock is refreshed by a LOCK request without a body, the lock is
 * identified by the "If" header.
 */

static ngx_int_t
ngx_http_dav_ext_lock_refresh(ngx_http_request_t *r)
{
    uint32_t                      *token;
    ngx_int_t                      rc;
    ngx_uint_t                     i;
    ngx_array_t                    tokens;
    ngx_http_dav_ext_lock_t       *lock;
    ngx_http_dav_ext_node_t       *node;
    ngx_http_dav_ext_loc_conf_t   *dlcf;
    ngx_http_dav_ext_lock_info_t   info;

    if (ngx_array_init(&tokens, r->pool, 4, sizeof(uint32_t)) != NGX_OK) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    /* the conditions were already evaluated in the precontent phase */

    rc = ngx_http_dav_ext_if(r, &tokens, 0);
    if (rc != NGX_OK) {
        return rc;
    }

    if (tokens.nelts == 0) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "client sent LOCK without body and lock token");
        return NGX_HTTP_BAD_REQUEST;
    }

    dlcf = ngx_http_get_module_loc_conf(r, ngx_http_dav_ext_module);
    lock = dlcf->shm_zone->data;

    token = tokens.elts;
    node = NULL;

    ngx_shmtx_lock(&lock->shpool->mutex);

    for (i = 0; i < tokens.nelts && node == NULL; i++) {
        node = ngx_http_dav_ext_lock_find(lock, token[i], &r->uri);
    }

    if (node == NULL) {
        ngx_shmtx_unlock(&lock->shpool->mutex);
        return NGX_HTTP_PRECONDITION_FAILED;
    }

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http dav_ext refresh lock");

    node->expire = ngx_time() + lock->timeout;

    ngx_queue_remove(&node->queue);
    ngx_queue_insert_tail(&lock->sh->queue, &node->queue);

    rc = ngx_http_dav_ext_copy_lock(r, node, &info);

    ngx_shmtx_unlock(&lock->shpool->mutex);

    if (rc != NGX_OK) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    return ngx_http_dav_ext_lock_response(r, NGX_HTTP_OK, &info, 1);
}


static ngx_int_t
ngx_http_dav_ext_lock_response(ngx_http_request_t *r, ngx_uint_t status,
    ngx_http_dav_ext_lock_info_t *info, ngx_uint_t refresh)
{
    size_t                     len;
    u_char                    *p;
    ngx_int_t                  rc;
    ngx_buf_t                 *b;
    ngx_array_t                locks;
    ngx_chain_t                cl;
    ngx_table_elt_t           *h;
    ngx_http_dav_ext_entry_t   entry;

    static u_char head[] =
        "<?xml version=\"1.0\" encoding=\"utf-8\" ?>\n"
        "<D:prop xmlns:D=\"DAV:\">\n";

    static u_char tail[] =
        "</D:prop>\n";

    ngx_memzero(&entry, sizeof(ngx_http_dav_ext_entry_t));
    ngx_memzero(&locks, sizeof(ngx_array_t));

    locks.elts = info;
    locks.nelts = 1;

    entry.locks = &locks;

    len = sizeof(head) - 1
          + ngx_http_dav_ext_format_lockdiscovery(r, NULL, &entry)
          + sizeof(tail) - 1;

    b = ngx_create_temp_buf(r->pool, len);
    if (b == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    b->last = ngx_cpymem(b->last, head, sizeof(head) - 1);
    b->last = (u_char *) ngx_http_dav_ext_format_lockdiscovery(r, b->last,
                                                               &entry);
    b->last = ngx_cpymem(b->last, tail, sizeof(tail) - 1);

    b->last_buf = (r == r->main) ? 1 : 0;
    b->last_in_chain = 1;

    cl.buf = b;
    cl.next = NULL;

    r->headers_out.status = status;
    r->headers_out.content_length_n = b->last - b->pos;

    r->headers_out.content_type_len = sizeof("text/xml") - 1;
    ngx_str_set(&r->headers_out.content_type, "text/xml");
    r->headers_out.content_type_lowcase = NULL;

    ngx_str_set(&r->headers_out.charset, "utf-8");

    /* preconditions were already checked, before the lock was created */

    r->disable_not_modified = 1;

    if (refresh) {
        goto send;
    }

    h = ngx_list_push(&r->headers_out.headers);
    if (h == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    ngx_str_set(&h->key, "Lock-Token");

    p = ngx_pnalloc(r->pool, ngx_http_dav_ext_format_token(NULL, info->token,
                                                       1));
    if (p == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    h->value.data = p;
    h->value.len = (u_char *) ngx_http_dav_ext_format_token(p, info->token, 1)
                   - p;
    h->hash = 1;

send:

    rc = ngx_http_send_header(r);

    if (rc == NGX_ERROR || rc > NGX_OK || r->header_only) {
        return rc;
    }

    return ngx_http_output_filter(r, &cl);
}


static ngx_int_t
ngx_http_dav_ext_unlock_handler(ngx_http_request_t *r)
{
    uint32_t                      token;
    ngx_http_dav_ext_lock_t      *lock;
    ngx_http_dav_ext_node_t      *node;
    ngx_http_dav_ext_loc_conf_t  *dlcf;

    token = ngx_http_dav_ext_lock_token(r);

    if (token == 0) {
        return NGX_HTTP_BAD_REQUEST;
    }

    dlcf = ngx_http_get_module_loc_conf(r, ngx_http_dav_ext_module);
    lock = dlcf->shm_zone->data;

    ngx_shmtx_lock(&lock->shpool->mutex);

    node = ngx_http_dav_ext_lock_find(lock, token, &r->uri);

    if (node == NULL) {
        ngx_shmtx_unlock(&lock->shpool->mutex);
        return NGX_HTTP_CONFLICT;
    }

    ngx_queue_remove(&node->queue);
    ngx_slab_free_locked(lock->shpool, node);

    ngx_shmtx_unlock(&lock->shpool->mutex);

    ngx_log_debug0(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http dav_ext delete lock");

    return NGX_HTTP_NO_CONTENT;
}


static ngx_int_t
ngx_http_dav_ext_depth(ngx_http_request_t *r, ngx_int_t default_depth)
{
    ngx_table_elt_t  *depth;

    depth = r->headers_in.depth;

    if (depth == NULL) {
        return default_depth;
    }

    if (depth->value.len == 1) {

        if (depth->value.data[0] == '0') {
            return 0;
        }

        if (depth->value.data[0] == '1') {
            return 1;
        }

    } else {

        if (depth->value.len == sizeof("infinity") - 1
            && ngx_strcmp(depth->value.data, "infinity") == 0)
        {
            return NGX_MAX_INT_T_VALUE;
        }
    }

    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                  "client sent invalid \"Depth\" header: \"%V\"",
                  &depth->value);

    return NGX_ERROR;
}


static ngx_table_elt_t *
ngx_http_dav_ext_find_header(ngx_http_request_t *r, char *name)
{
    size_t            len;
    ngx_uint_t        i;
    ngx_list_part_t  *part;
    ngx_table_elt_t  *header;

    len = ngx_strlen(name);

    part = &r->headers_in.headers.part;
    header = part->elts;

    for (i = 0; /* void */ ; i++) {

        if (i >= part->nelts) {
            if (part->next == NULL) {
                break;
            }

            part = part->next;
            header = part->elts;
            i = 0;
        }

        if (header[i].key.len == len
            && ngx_strncasecmp(header[i].key.data, (u_char *) name, len) == 0)
        {
            return &header[i];
        }
    }

    return NULL;
}


/* returns 0 for anything but a token of this module */

static uint32_t
ngx_http_dav_ext_parse_token(u_char *p, size_t len)
{
    u_char      ch;
    uint32_t    token;
    ngx_uint_t  n;

    if (len != sizeof("urn:deadbeef") - 1 || ngx_strncmp(p, "urn:", 4) != 0) {
        return 0;
    }

    p += 4;
    token = 0;

    for (n = 0; n < 8; n++) {
        ch = *p++;

        if (ch >= '0' && ch <= '9') {
            token = token * 16 + (ch - '0');
            continue;
        }

        ch = (u_char) (ch | 0x20);

        if (ch >= 'a' && ch <= 'f') {
            token = token * 16 + (ch - 'a' + 10);
            continue;
        }

        return 0;
    }

    return token;
}


static uint32_t
ngx_http_dav_ext_lock_token(ngx_http_request_t *r)
{
    ngx_str_t        *value;
    ngx_table_elt_t  *header;

    header = ngx_http_dav_ext_find_header(r, "lock-token");
    if (header == NULL) {
        return 0;
    }

    value = &header->value;

    if (value->len < 2
        || value->data[0] != '<' || value->data[value->len - 1] != '>')
    {
        return 0;
    }

    return ngx_http_dav_ext_parse_token(value->data + 1, value->len - 2);
}


/*
 * RFC4918, 10.4:
 * The "If" header is a disjunction of lists, each list is a conjunction
 * of conditions.  A list applies to the resource given by the preceding tag
 * or, without a tag, to the request URI.  All lock tokens in the header are
 * considered submitted, no matter how their conditions evaluate.
 */

static ngx_int_t
ngx_http_dav_ext_if(ngx_http_request_t *r, ngx_array_t *tokens,
    ngx_uint_t evaluate)
{
    u_char           *p, *q, *last;
    uint32_t          token, *t;
    ngx_str_t         uri;
    ngx_uint_t        local, not, match, list, result, n;
    ngx_table_elt_t  *header;

    header = ngx_http_dav_ext_find_header(r, "if");
    if (header == NULL) {
        return NGX_OK;
    }

    p = header->value.data;
    last = p + header->value.len;

    uri = r->uri;
    local = 1;
    result = 0;

#define ngx_http_dav_ext_skip_ws(p, last)                                     \
    while (p < last && (*p == ' ' || *p == '\t')) { p++; }

    ngx_http_dav_ext_skip_ws(p, last);

    if (p == last) {
        goto invalid;
    }

    while (p < last) {

        if (*p == '<') {
            q = ngx_strlchr(p, last, '>');
            if (q == NULL) {
                goto invalid;
            }

            uri.data = p + 1;
            uri.len = q - uri.data;

            /* nothing is known about resources of other servers */

            local = (ngx_http_dav_ext_local_uri(r, &uri) == NGX_OK);

            p = q + 1;
            ngx_http_dav_ext_skip_ws(p, last);
        }

        if (p == last || *p != '(') {
            goto invalid;
        }

        p++;
        list = 1;

        for (n = 0; /* void */ ; n++) {

            ngx_http_dav_ext_skip_ws(p, last);

            if (p < last && *p == ')') {
                p++;
                break;
            }

            not = 0;

            if (last - p > 3 && ngx_strncasecmp(p, (u_char *) "Not", 3) == 0) {
                not = 1;
                p += 3;
                ngx_http_dav_ext_skip_ws(p, last);
            }

            if (p == last) {
                goto invalid;
            }

            if (*p == '<') {
                q = ngx_strlchr(p, last, '>');
                if (q == NULL) {
                    goto invalid;
                }

                match = 0;
                token = ngx_http_dav_ext_parse_token(p + 1, q - p - 1);

                if (token) {
                    t = ngx_array_push(tokens);
                    if (t == NULL) {
                        return NGX_HTTP_INTERNAL_SERVER_ERROR;
                    }

                    *t = token;

                    match = evaluate && local
                            && ngx_http_dav_ext_if_token(r, &uri, token);
                }

                p = q + 1;

            } else if (*p == '[') {

                /* the tag itself may contain "]" */

                q = ngx_strlchr(p, last, '"');
                if (q) {
                    q = ngx_strlchr(q + 1, last, '"');
                }

                if (q == NULL || q + 1 == last || q[1] != ']') {
                    goto invalid;
                }

                match = evaluate && local
                        && ngx_http_dav_ext_if_etag(r, &uri, p + 1, q - p);

                p = q + 2;

            } else {
                goto invalid;
            }

            if (match == not) {
                list = 0;
            }
        }

        if (n == 0) {
            goto invalid;
        }

        if (list) {
            result = 1;
        }

        ngx_http_dav_ext_skip_ws(p, last);
    }

    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                   "http dav_ext if: %ui", result);

    if (evaluate && !result) {
        return NGX_HTTP_PRECONDITION_FAILED;
    }

    return NGX_OK;

invalid:

    ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                  "client sent invalid \"If\" header: \"%V\"", &header->value);

    return NGX_HTTP_BAD_REQUEST;
}


static ngx_uint_t
ngx_http_dav_ext_if_token(ngx_http_request_t *r, ngx_str_t *uri,
    uint32_t token)
{
    ngx_uint_t                    found;
    ngx_http_dav_ext_lock_t      *lock;
    ngx_http_dav_ext_loc_conf_t  *dlcf;

    dlcf = ngx_http_get_module_loc_conf(r, ngx_http_dav_ext_module);

    if (dlcf->shm_zone == NULL) {
        return 0;
    }

    lock = dlcf->shm_zone->data;

    ngx_shmtx_lock(&lock->shpool->mutex);
    found = (ngx_http_dav_ext_lock_find(lock, token, uri) != NULL);
    ngx_shmtx_unlock(&lock->shpool->mutex);

    return found;
}


static ngx_uint_t
ngx_http_dav_ext_if_etag(ngx_http_request_t *r, ngx_str_t *uri, u_char *data,
    size_t len)
{
    ngx_str_t  etag;

    /* weak tags never match, as the strong comparison is used */

    return ngx_http_dav_ext_get_etag(r, uri, &etag) == NGX_OK
           && etag.len == len
           && ngx_memcmp(etag.data, data, len) == 0;
}


/*
 * "If-Match" and "If-None-Match" of requests that modify a resource,
 * nginx itself only handles them for GET and HEAD.
 */

static ngx_int_t
ngx_http_dav_ext_preconditions(ngx_http_request_t *r)
{
    ngx_int_t         rc;
    ngx_str_t         etag;
    ngx_table_elt_t  *match, *none;

    match = r->headers_in.if_match;
    none = r->headers_in.if_none_match;

    if (match == NULL && none == NULL) {
        return NGX_OK;
    }

    rc = ngx_http_dav_ext_get_etag(r, &r->uri, &etag);

    if (rc == NGX_ERROR) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    if (match
        && (rc != NGX_OK || !ngx_http_dav_ext_etag_list(match, &etag, 0)))
    {
        return NGX_HTTP_PRECONDITION_FAILED;
    }

    if (none && rc == NGX_OK && ngx_http_dav_ext_etag_list(none, &etag, 1)) {
        return NGX_HTTP_PRECONDITION_FAILED;
    }

    return NGX_OK;
}


static ngx_uint_t
ngx_http_dav_ext_etag_list(ngx_table_elt_t *header, ngx_str_t *etag,
    ngx_uint_t weak)
{
    u_char      *p, *q, *last;
    ngx_uint_t   is_weak;

    while (header) {
        p = header->value.data;
        last = p + header->value.len;

        if (header->value.len == 1 && *p == '*') {
            return 1;
        }

        while (p < last) {

            if (*p == ' ' || *p == '\t' || *p == ',') {
                p++;
                continue;
            }

            is_weak = 0;

            if (last - p > 2 && p[0] == 'W' && p[1] == '/') {
                is_weak = 1;
                p += 2;
            }

            if (*p != '"') {
                break;
            }

            q = ngx_strlchr(p + 1, last, '"');
            if (q == NULL) {
                break;
            }

            q++;

            if ((weak || !is_weak)
                && etag->len == (size_t) (q - p)
                && ngx_memcmp(etag->data, p, etag->len) == 0)
            {
                return 1;
            }

            p = q;
        }

#if (nginx_version >= 1023000)
        header = header->next;
#else
        header = NULL;
#endif
    }

    return 0;
}


/*
 * Returns NGX_DECLINED if there is no such resource; the tag of a collection
 * is empty.
 */

static ngx_int_t
ngx_http_dav_ext_get_etag(ngx_http_request_t *r, ngx_str_t *uri,
    ngx_str_t *etag)
{
    size_t                     root;
    u_char                    *last;
    ngx_str_t                  path, saved;
    ngx_file_info_t            fi;
    ngx_http_core_loc_conf_t  *clcf;

    clcf = ngx_http_get_module_loc_conf(r, ngx_http_core_module);

    if (clcf->alias
        && (uri->len != r->uri.len
            || ngx_memcmp(uri->data, r->uri.data, uri->len) != 0))
    {
        /* only a resource of the same location can be mapped with alias */

        if (clcf->alias == NGX_MAX_SIZE_T_VALUE
            || uri->len < clcf->alias
            || ngx_memcmp(uri->data, r->uri.data, clcf->alias) != 0)
        {
            return NGX_DECLINED;
        }
    }

    saved = r->uri;
    r->uri = *uri;

    last = ngx_http_map_uri_to_path(r, &path, &root, 0);

    r->uri = saved;

    if (last == NULL) {
        return NGX_ERROR;
    }

    if (ngx_file_info(path.data, &fi) == NGX_FILE_ERROR) {
        return NGX_DECLINED;
    }

    ngx_str_null(etag);

    if (ngx_is_dir(&fi)) {
        return NGX_OK;
    }

    etag->data = ngx_pnalloc(r->pool,
                             NGX_TIME_T_LEN + NGX_OFF_T_LEN + sizeof("\"-\""));
    if (etag->data == NULL) {
        return NGX_ERROR;
    }

    /* same format as ngx_http_set_etag() */

    etag->len = ngx_sprintf(etag->data, "\"%xT-%xO\"", ngx_file_mtime(&fi),
                            ngx_file_size(&fi))
                - etag->data;

    return NGX_OK;
}


static uintptr_t
ngx_http_dav_ext_format_propfind(ngx_http_request_t *r, u_char *dst,
    ngx_http_dav_ext_entry_t *entry, ngx_http_dav_ext_xml_ctx_t *xctx)
{
    size_t      len;
    ngx_uint_t  props, absent;

    static u_char head[] =
        "<D:response>\n"
        "<D:href>";

    /* uri */

    static u_char head_end[] =
        "</D:href>\n";

    static u_char prop[] =
        "<D:propstat>\n"
        "<D:prop>\n";

    /* properties */

    static u_char found[] =
        "</D:prop>\n"
        "<D:status>HTTP/1.1 200 OK</D:status>\n"
        "</D:propstat>\n";

    static u_char not_found[] =
        "</D:prop>\n"
        "<D:status>HTTP/1.1 404 Not Found</D:status>\n"
        "</D:propstat>\n";

    static u_char tail[] =
        "</D:response>\n";

    static u_char names[] =
        "<D:displayname/>\n"
        "<D:getlastmodified/>\n"
        "<D:resourcetype/>\n"
        "<D:lockdiscovery/>\n"
        "<D:supportedlock/>\n";

    /* not defined on collections */

    static u_char getcontentlength[] =
        "<D:getcontentlength/>\n";

    static u_char getetag[] =
        "<D:getetag/>\n";

    static u_char supportedlock[] =
        "<D:lockentry>\n"
        "<D:lockscope><D:exclusive/></D:lockscope>\n"
        "<D:locktype><D:write/></D:locktype>\n"
        "</D:lockentry>\n"
        "<D:lockentry>\n"
        "<D:lockscope><D:shared/></D:lockscope>\n"
        "<D:locktype><D:write/></D:locktype>\n"
        "</D:lockentry>\n";

    props = xctx->props;
    absent = 0;

    if (entry->dir) {
        absent = NGX_HTTP_DAV_EXT_PROP_GETCONTENTLENGTH
                 |NGX_HTTP_DAV_EXT_PROP_GETETAG;

        props &= ~absent;
        absent &= xctx->requested;
    }

    if (dst == NULL) {
        len = sizeof(head) - 1
              + sizeof(head_end) - 1
              + sizeof(prop) - 1
              + sizeof(found) - 1
              + sizeof(prop) - 1
              + xctx->missing.len
              + sizeof(getcontentlength) - 1
              + sizeof(getetag) - 1
              + sizeof(not_found) - 1
              + sizeof(tail) - 1;

        len += entry->uri.len + ngx_escape_html(NULL, entry->uri.data,
                                                entry->uri.len);

        if (props & NGX_HTTP_DAV_EXT_PROP_NAMES) {
            len += sizeof(names) - 1
                   + sizeof(getcontentlength) - 1
                   + sizeof(getetag) - 1;

        } else {
            len += sizeof("<D:displayname>"
                          "</D:displayname>\n"

                          "<D:getcontentlength>"
                          "</D:getcontentlength>\n"

                          "<D:getlastmodified>"
                          "Mon, 28 Sep 1970 06:00:00 GMT"
                          "</D:getlastmodified>\n"

                          "<D:getetag>\"-\""
                          "</D:getetag>\n"

                          "<D:resourcetype>"
                          "<D:collection/>"
                          "</D:resourcetype>\n"

                          "<D:supportedlock>\n"
                          "</D:supportedlock>\n") - 1;

            /* displayname */
            len += entry->name.len
                   + ngx_escape_html(NULL, entry->name.data, entry->name.len);

            /* getcontentlength */
            len += NGX_OFF_T_LEN;

            /* getetag */
            len += NGX_TIME_T_LEN + NGX_OFF_T_LEN;

            /* lockdiscovery */
            len += ngx_http_dav_ext_format_lockdiscovery(r, NULL, entry);

            /* supportedlock */
            if (entry->lock_supported) {
                len += sizeof(supportedlock) - 1;
            }
        }

        return len;
    }

    dst = ngx_cpymem(dst, head, sizeof(head) - 1);
    dst = (u_char *) ngx_escape_html(dst, entry->uri.data, entry->uri.len);
    dst = ngx_cpymem(dst, head_end, sizeof(head_end) - 1);

    if (props == 0 && (absent || xctx->missing.len)) {
        goto missing;
    }

    dst = ngx_cpymem(dst, prop, sizeof(prop) - 1);

    if (props & NGX_HTTP_DAV_EXT_PROP_NAMES) {
        dst = ngx_cpymem(dst, names, sizeof(names) - 1);

        if (!entry->dir) {
            dst = ngx_cpymem(dst, getcontentlength,
                             sizeof(getcontentlength) - 1);
            dst = ngx_cpymem(dst, getetag, sizeof(getetag) - 1);
        }

    } else {
        if (props & NGX_HTTP_DAV_EXT_PROP_DISPLAYNAME) {
            dst = ngx_cpymem(dst, "<D:displayname>",
                             sizeof("<D:displayname>") - 1);
            dst = (u_char *) ngx_escape_html(dst, entry->name.data,
                                             entry->name.len);
            dst = ngx_cpymem(dst, "</D:displayname>\n",
                             sizeof("</D:displayname>\n") - 1);
        }

        if (props & NGX_HTTP_DAV_EXT_PROP_GETCONTENTLENGTH) {
            dst = ngx_sprintf(dst, "<D:getcontentlength>%O"
                                   "</D:getcontentlength>\n", entry->size);
        }

        if (props & NGX_HTTP_DAV_EXT_PROP_GETLASTMODIFIED) {
            dst = ngx_cpymem(dst, "<D:getlastmodified>",
                             sizeof("<D:getlastmodified>") - 1);
            dst = ngx_http_time(dst, entry->mtime);
            dst = ngx_cpymem(dst, "</D:getlastmodified>\n",
                             sizeof("</D:getlastmodified>\n") - 1);
        }

        if (props & NGX_HTTP_DAV_EXT_PROP_GETETAG) {

            /* same format as ngx_http_set_etag(), so it matches GET */

            dst = ngx_sprintf(dst, "<D:getetag>\"%xT-%xO\"</D:getetag>\n",
                              entry->mtime, entry->size);
        }

        if (props & NGX_HTTP_DAV_EXT_PROP_RESOURCETYPE) {
            dst = ngx_cpymem(dst, "<D:resourcetype>",
                             sizeof("<D:resourcetype>") - 1);

            if (entry->dir) {
                dst = ngx_cpymem(dst, "<D:collection/>",
                                 sizeof("<D:collection/>") - 1);
            }

            dst = ngx_cpymem(dst, "</D:resourcetype>\n",
                             sizeof("</D:resourcetype>\n") - 1);
        }

        if (props & NGX_HTTP_DAV_EXT_PROP_LOCKDISCOVERY) {
            dst = (u_char *) ngx_http_dav_ext_format_lockdiscovery(r, dst,
                                                                   entry);
        }

        if (props & NGX_HTTP_DAV_EXT_PROP_SUPPORTEDLOCK) {
            dst = ngx_cpymem(dst, "<D:supportedlock>\n",
                             sizeof("<D:supportedlock>\n") - 1);

            if (entry->lock_supported) {
                dst = ngx_cpymem(dst, supportedlock, sizeof(supportedlock) - 1);
            }

            dst = ngx_cpymem(dst, "</D:supportedlock>\n",
                             sizeof("</D:supportedlock>\n") - 1);
        }
    }

    dst = ngx_cpymem(dst, found, sizeof(found) - 1);

missing:

    /*
     * RFC4918, 9.1:
     * A request to retrieve the value of a property that does not exist
     * is an error and MUST be noted with a 404 (Not Found) status value.
     */

    if (absent || xctx->missing.len) {
        dst = ngx_cpymem(dst, prop, sizeof(prop) - 1);

        if (absent & NGX_HTTP_DAV_EXT_PROP_GETCONTENTLENGTH) {
            dst = ngx_cpymem(dst, getcontentlength,
                             sizeof(getcontentlength) - 1);
        }

        if (absent & NGX_HTTP_DAV_EXT_PROP_GETETAG) {
            dst = ngx_cpymem(dst, getetag, sizeof(getetag) - 1);
        }

        dst = ngx_cpymem(dst, xctx->missing.data, xctx->missing.len);
        dst = ngx_cpymem(dst, not_found, sizeof(not_found) - 1);
    }

    dst = ngx_cpymem(dst, tail, sizeof(tail) - 1);

    return (uintptr_t) dst;
}


static uintptr_t
ngx_http_dav_ext_format_lockdiscovery(ngx_http_request_t *r, u_char *dst,
    ngx_http_dav_ext_entry_t *entry)
{
    size_t                         len;
    time_t                         now;
    ngx_uint_t                     i;
    ngx_http_dav_ext_lock_info_t  *info;

    if (entry->locks == NULL) {
        if (dst == NULL) {
            return sizeof("<D:lockdiscovery/>\n") - 1;
        }

        dst = ngx_cpymem(dst, "<D:lockdiscovery/>\n",
                         sizeof("<D:lockdiscovery/>\n") - 1);
        return (uintptr_t) dst;
    }

    info = entry->locks->elts;

    if (dst == NULL) {
        len = sizeof("<D:lockdiscovery>\n"
                     "</D:lockdiscovery>\n") - 1;

        for (i = 0; i < entry->locks->nelts; i++) {
            len += sizeof("<D:activelock>\n"
                          "<D:locktype><D:write/></D:locktype>\n"
                          "<D:lockscope><D:exclusive/></D:lockscope>\n"
                          "<D:depth>infinity</D:depth>\n"
                          "<D:timeout>Second-</D:timeout>\n"
                          "<D:locktoken><D:href></D:href></D:locktoken>\n"
                          "<D:lockroot><D:href></D:href></D:lockroot>\n"
                          "</D:activelock>\n") - 1;

            /* owner */
            len += info[i].owner.len;

            /* timeout */
            len += NGX_TIME_T_LEN;

            /* token */
            len += ngx_http_dav_ext_format_token(NULL, info[i].token, 0);

            /* lockroot */
            len += info[i].root.len + ngx_escape_html(NULL, info[i].root.data,
                                                      info[i].root.len);
        }

        return len;
    }

    now = ngx_time();

    dst = ngx_cpymem(dst, "<D:lockdiscovery>\n",
                     sizeof("<D:lockdiscovery>\n") - 1);

    for (i = 0; i < entry->locks->nelts; i++) {

        dst = ngx_cpymem(dst, "<D:activelock>\n",
                         sizeof("<D:activelock>\n") - 1);

        dst = ngx_cpymem(dst, "<D:locktype><D:write/></D:locktype>\n",
                         sizeof("<D:locktype><D:write/></D:locktype>\n") - 1);

        dst = ngx_sprintf(dst, "<D:lockscope><D:%s/></D:lockscope>\n",
                          info[i].shared ? "shared" : "exclusive");

        dst = ngx_sprintf(dst, "<D:depth>%s</D:depth>\n",
                          info[i].infinite ? "infinity" : "0");

        if (info[i].owner.len) {
            dst = ngx_cpymem(dst, info[i].owner.data, info[i].owner.len);
        }

        dst = ngx_sprintf(dst, "<D:timeout>Second-%T</D:timeout>\n",
                          ngx_max(info[i].expire - now, 0));

        dst = ngx_cpymem(dst, "<D:locktoken><D:href>",
                         sizeof("<D:locktoken><D:href>") - 1);
        dst = (u_char *) ngx_http_dav_ext_format_token(dst, info[i].token, 0);
        dst = ngx_cpymem(dst, "</D:href></D:locktoken>\n",
                         sizeof("</D:href></D:locktoken>\n") - 1);

        dst = ngx_cpymem(dst, "<D:lockroot><D:href>",
                         sizeof("<D:lockroot><D:href>") - 1);
        dst = (u_char *) ngx_escape_html(dst, info[i].root.data,
                                         info[i].root.len);
        dst = ngx_cpymem(dst, "</D:href></D:lockroot>\n",
                         sizeof("</D:href></D:lockroot>\n") - 1);

        dst = ngx_cpymem(dst, "</D:activelock>\n",
                         sizeof("</D:activelock>\n") - 1);
    }

    dst = ngx_cpymem(dst, "</D:lockdiscovery>\n",
                     sizeof("</D:lockdiscovery>\n") - 1);

    return (uintptr_t) dst;
}


static uintptr_t
ngx_http_dav_ext_format_token(u_char *dst, uint32_t token, ngx_uint_t brackets)
{
    ngx_uint_t  n;

    static u_char  hex[] = "0123456789abcdef";

    if (dst == NULL) {
        return sizeof("<urn:deadbeef>") - 1 + (brackets ? 2 : 0);
    }

    if (brackets) {
        *dst++ = '<';
    }

    dst = ngx_cpymem(dst, "urn:", 4);

    for (n = 0; n < 4; n++) {
        *dst++ = hex[token >> 28];
        *dst++ = hex[(token >> 24) & 0xf];
        token <<= 8;
    }

    if (brackets) {
        *dst++ = '>';
    }

    return (uintptr_t) dst;
}


static ngx_int_t
ngx_http_dav_ext_init_zone(ngx_shm_zone_t *shm_zone, void *data)
{
    ngx_http_dav_ext_lock_t *olock = data;

    size_t                    len;
    ngx_http_dav_ext_lock_t  *lock;

    lock = shm_zone->data;

    if (olock) {
        lock->sh = olock->sh;
        lock->shpool = olock->shpool;
        return NGX_OK;
    }

    lock->shpool = (ngx_slab_pool_t *) shm_zone->shm.addr;

    if (shm_zone->shm.exists) {
        lock->sh = lock->shpool->data;
        return NGX_OK;
    }

    lock->sh = ngx_slab_alloc(lock->shpool, sizeof(ngx_http_dav_ext_lock_sh_t));
    if (lock->sh == NULL) {
        return NGX_ERROR;
    }

    lock->shpool->data = lock->sh;

    ngx_queue_init(&lock->sh->queue);

    len = sizeof(" in dav_ext zone \"\"") + shm_zone->shm.name.len;

    lock->shpool->log_ctx = ngx_slab_alloc(lock->shpool, len);
    if (lock->shpool->log_ctx == NULL) {
        return NGX_ERROR;
    }

    ngx_sprintf(lock->shpool->log_ctx, " in dav_ext zone \"%V\"%Z",
                &shm_zone->shm.name);

    return NGX_OK;
}


static void *
ngx_http_dav_ext_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_dav_ext_loc_conf_t  *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_http_dav_ext_loc_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    /*
     * set by ngx_pcalloc():
     *
     *     conf->shm_zone = NULL;
     */

    return conf;
}


static char *
ngx_http_dav_ext_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_dav_ext_loc_conf_t  *prev = parent;
    ngx_http_dav_ext_loc_conf_t  *conf = child;

    ngx_conf_merge_bitmask_value(conf->methods, prev->methods,
                         (NGX_CONF_BITMASK_SET|NGX_HTTP_DAV_EXT_OFF));

    if (conf->shm_zone == NULL) {
        conf->shm_zone = prev->shm_zone;
    }

    return NGX_CONF_OK;
}


static char *
ngx_http_dav_ext_lock_zone(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    u_char                   *p;
    time_t                    timeout;
    ssize_t                   size;
    ngx_str_t                *value, name, s;
    ngx_uint_t                i;
    ngx_shm_zone_t           *shm_zone;
    ngx_http_dav_ext_lock_t  *lock;

    value = cf->args->elts;

    name.len = 0;
    size = 0;
    timeout = 60;

    for (i = 1; i < cf->args->nelts; i++) {

        if (ngx_strncmp(value[i].data, "zone=", 5) == 0) {

            name.data = value[i].data + 5;

            p = (u_char *) ngx_strchr(name.data, ':');

            if (p == NULL) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "invalid zone size \"%V\"", &value[i]);
                return NGX_CONF_ERROR;
            }

            name.len = p - name.data;

            s.data = p + 1;
            s.len = value[i].data + value[i].len - s.data;

            size = ngx_parse_size(&s);

            if (size == NGX_ERROR) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "invalid zone size \"%V\"", &value[i]);
                return NGX_CONF_ERROR;
            }

            if (size < (ssize_t) (8 * ngx_pagesize)) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "zone \"%V\" is too small", &value[i]);
                return NGX_CONF_ERROR;
            }

            continue;
        }

        if (ngx_strncmp(value[i].data, "timeout=", 8) == 0) {

            s.len = value[i].len - 8;
            s.data = value[i].data + 8;

            timeout = ngx_parse_time(&s, 1);
            if (timeout == (time_t) NGX_ERROR || timeout == 0) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "invalid timeout value \"%V\"", &value[i]);
                return NGX_CONF_ERROR;
            }

            continue;
        }

        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid parameter \"%V\"", &value[i]);
        return NGX_CONF_ERROR;
    }

    if (name.len == 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"%V\" must have \"zone\" parameter",
                           &cmd->name);
        return NGX_CONF_ERROR;
    }

    lock = ngx_pcalloc(cf->pool, sizeof(ngx_http_dav_ext_lock_t));
    if (lock == NULL) {
        return NGX_CONF_ERROR;
    }

    lock->timeout = timeout;

    shm_zone = ngx_shared_memory_add(cf, &name, size,
                                     &ngx_http_dav_ext_module);
    if (shm_zone == NULL) {
        return NGX_CONF_ERROR;
    }

    if (shm_zone->data) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "duplicate zone \"%V\"", &name);
        return NGX_CONF_ERROR;
    }

    shm_zone->init = ngx_http_dav_ext_init_zone;
    shm_zone->data = lock;

    return NGX_CONF_OK;
}


static char *
ngx_http_dav_ext_lock(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_dav_ext_loc_conf_t *dlcf = conf;

    ngx_str_t       *value, s;
    ngx_uint_t       i;
    ngx_shm_zone_t  *shm_zone;

    if (dlcf->shm_zone) {
        return "is duplicate";
    }

    value = cf->args->elts;

    shm_zone = NULL;

    for (i = 1; i < cf->args->nelts; i++) {

        if (ngx_strncmp(value[i].data, "zone=", 5) == 0) {

            s.len = value[i].len - 5;
            s.data = value[i].data + 5;

            shm_zone = ngx_shared_memory_add(cf, &s, 0,
                                             &ngx_http_dav_ext_module);
            if (shm_zone == NULL) {
                return NGX_CONF_ERROR;
            }

            if (shm_zone->init == NULL) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "unknown dav_ext lock zone \"%V\", "
                                   "it must be defined with "
                                   "\"dav_ext_lock_zone\" first", &s);
                return NGX_CONF_ERROR;
            }

            continue;
        }

        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid parameter \"%V\"", &value[i]);
        return NGX_CONF_ERROR;
    }

    if (shm_zone == NULL) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"%V\" must have \"zone\" parameter", &cmd->name);
        return NGX_CONF_ERROR;
    }

    dlcf->shm_zone = shm_zone;

    return NGX_CONF_OK;
}


static ngx_int_t
ngx_http_dav_ext_init(ngx_conf_t *cf)
{
    ngx_http_handler_pt        *h;
    ngx_http_core_main_conf_t  *cmcf;

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_PRECONTENT_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_dav_ext_precontent_handler;

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_CONTENT_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_dav_ext_content_handler;

    return NGX_OK;
}

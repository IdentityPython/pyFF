"""

An abstraction layer for metadata fetchers. Supports both synchronous and asynchronous fetchers with cache.

"""

from __future__ import annotations

import logging
import os
import traceback
from collections import defaultdict, deque
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from enum import Enum
from threading import Condition, Lock
from typing import TYPE_CHECKING, Any, Callable
from urllib.parse import quote as urlescape

import requests
from pydantic import BaseModel, ConfigDict, Field, field_validator
from pyuppsala.etree import ElementTree
from requests.adapters import Response

from pyff.constants import config
from pyff.exceptions import ResourceException
from pyff.fetch import make_fetcher
from pyff.logs import get_log

# Native (Rust, GIL-free) batch fetcher, used by Resource.reload when
# config.use_native_fetcher is on. Optional: pyuppsala may be built without
# its "net" feature, in which case the flag silently falls back to requests.
try:
    from pyuppsala import fetch_many as _native_fetch_many
except ImportError:
    _native_fetch_many = None

from pyff import __version__ as _pyff_version
from pyff.utils import (
    Watchable,
    hex_digest,
    img_to_data,
    non_blocking_lock,
    resource_string,
    safe_write,
    url_get,
    utc_now,
)

if TYPE_CHECKING:
    from pyff.parse import ParserInfo, PyffParser
    from pyff.pipes import PipelineCallback
    from pyff.utils import Lambda

    # ensure static analysis doesn't flag these as unused
    assert PyffParser
    assert PipelineCallback
    assert Lambda

requests.packages.urllib3.disable_warnings()

log = get_log(__name__)


class URLHandler:
    def __init__(self, *args, **kwargs):
        log.debug(f"create urlhandler {args} {kwargs}")
        self.pending: dict[str, Resource] = {}
        self.name = kwargs.pop('name', None)
        self.content_handler = kwargs.pop('content_handler', None)
        self._setup()

    def _setup(self):
        self.done = Condition()
        self.lock = Lock()
        self.fetcher = make_fetcher(name=self.name, content_handler=self.content_handler)
        self.fetcher.add_watcher(self)

    def __getstate__(self):
        return dict(name=self.name)

    def __setstate__(self, state):
        self.__dict__.update(state)
        self._setup()

    def is_done(self):
        return self.count == 0

    def thing_to_url(self, t):
        return t

    @property
    def count(self):
        return len(self.pending)

    def schedule(self, things):
        try:
            self.lock.acquire()
            self.i_schedule(things)
        finally:
            self.lock.release()

    def i_schedule(self, things):
        for t in things:
            url = self.thing_to_url(t)
            self.pending[url] = t
            self.fetcher.schedule(url)

    def i_handle(self, t, url=None, response=None, exception=None, last_fetched=None):
        raise NotImplementedError()

    def __call__(self, watched=None, url=None, response=None, exception=None, last_fetched=None):
        if url in self.pending:
            t = self.pending[url]
            with self.lock:
                log.debug(f"RESPONSE url={url}, exception={exception} @ {self.count}")
                self.i_handle(t, url=url, response=response, exception=exception, last_fetched=last_fetched)
                del self.pending[url]

        if self.is_done():
            try:
                self.done.acquire()
                self.done.notify()
            finally:
                self.done.release()


class IconHandler(URLHandler):
    def __init__(self, *args, **kwargs):
        kwargs['content_handler'] = IconHandler._convert_image_response
        super().__init__(self, *args, **kwargs)
        self.icon_store = kwargs.pop('icon_store')

    @staticmethod
    def _convert_image_response(response):
        return img_to_data(response.content, response.headers.get('Content-Type'))

    def i_handle(self, t, url=None, response=None, exception=None, last_fetched=None):
        try:
            if exception is None:
                self.icon_store.update(url, response)
            else:
                self.icon_store.update(url, None, info=dict(exception=exception))
        except BaseException as ex:
            log.debug(traceback.format_exc())
            log.error(f'Failed handling icon: {ex}')


class ResourceHandler(URLHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(self, *args, **kwargs)

    def thing_to_url(self, t: Resource) -> str | None:
        return t.url

    def i_handle(self, t: Resource, url=None, response=None, exception=None, last_fetched=None):
        try:
            if exception is not None:
                t.info.exception = exception
            else:
                children = t.parse(lambda u, v: response)
                if t.t is None:
                    log.debug(f'no thing while i_handle {url}')
                self.i_schedule(children)
        except BaseException as ex:
            log.debug(traceback.format_exc())
            log.error(f'Failed handling resource: {ex}')
            t.info.exception = ex


class _CIHeaders(dict):
    """Response-header dict with case-insensitive ``get`` (the native fetcher
    lowercases header names; callers ask for e.g. ``'ETag'`` like requests)."""

    def get(self, key, default=None):
        return super().get(key.lower(), default)


class _NativeResponse:
    """Minimal ``requests.Response`` stand-in over a pyuppsala ``FetchResult``,
    exposing exactly the attributes ``Resource.load_resource`` reads."""

    __slots__ = ('status_code', 'reason', 'headers', 'encoding', '_body')

    def __init__(self, fr):
        self.status_code = int(fr.status)
        self.reason = fr.reason
        self.headers = _CIHeaders(fr.headers)
        content_type = self.headers.get('Content-Type', '')
        self.encoding = None
        if 'charset=' in content_type:
            self.encoding = content_type.split('charset=')[-1].split(';')[0].strip() or None
        self._body = fr.body

    @property
    def ok(self):
        # Mirror requests.Response.ok (anything below 400).
        return self.status_code < 400

    @property
    def text(self):
        return self._body.decode(self.encoding or 'utf-8', 'replace')


class ResourceOpts(BaseModel):
    alias: str | None = Field(None, alias='as')  # TODO: Rename to 'name'?
    # certificates (file or PEM text) or SHA1 fingerprints to use for signature verification; a signature by any
    # one of them is accepted, which allows key rollovers
    verify: list[str] | None = None
    # TODO: move classes to make the correct typing work: Iterable[Union[Lambda, PipelineCallback]] = Field([])
    via: list[Callable] = Field([])
    # A list of callbacks that can be used to pre-process parsed metadata before validation. Use as a clue-bat.
    # TODO: sort imports to make the correct typing work: Iterable[PipelineCallback] = Field([])
    cleanup: list[Callable] = Field([])
    fail_on_error: bool = False
    # remove invalid EntityDescriptor elements rather than raise an error
    filter_invalid: bool = True
    # set to False to turn off all XML schema validation
    validate_schema: bool = Field(True, alias='validate')
    verify_tls: bool = False
    model_config = ConfigDict(arbitrary_types_allowed=True)

    @field_validator('verify', mode='before')
    @classmethod
    def _wrap_single_verify(cls, value):
        return [value] if isinstance(value, str) else value

    def to_dict(self) -> dict[str, Any]:
        res = self.model_dump()
        # Compensate for the 'alias' field options
        res['as'] = res.pop('alias')
        res['validate'] = res.pop('validate_schema')
        return res


class ResourceLoadState(str, Enum):
    Fetched = 'Fetched'
    Parsing = 'Parsing'
    Parsed = 'Parsed'
    Ready = 'Ready'


class ResourceInfo(BaseModel):
    resource: str  # URL
    state: ResourceLoadState | None = None
    http_headers: dict[str, Any] = Field({})
    reason: str | None = None
    status_code: str | None = None  # HTTP status code as string. TODO: change to int
    parser_info: ParserInfo | None = None
    expired: bool | None = None
    exception: BaseException | None = None
    model_config = ConfigDict(arbitrary_types_allowed=True)

    def to_dict(self) -> dict[str, Any]:
        def _format_key(k: str) -> str:
            special = {'http_headers': 'HTTP Response Headers'}
            if k in special:
                return special[k]
            # Turn validation_errors into 'Validation Errors'
            return k.replace('_', ' ').title()

        res = {_format_key(k): v for k, v in self.model_dump().items()}

        if self.parser_info:
            # Move contents from sub-dict to top of dict, for backwards compatibility
            res.update(self.parser_info.to_dict())
        del res['Parser Info']

        # backwards compat
        if res['Description'] == 'SAML Metadata':
            del res['Description']
        if res['Exception'] is None:
            del res['Exception']

        return res


class Resource(Watchable):
    def __init__(self, url: str | None, opts: ResourceOpts):
        super().__init__()
        self.url: str | None = url
        self.opts: ResourceOpts = opts
        self.t: ElementTree | None = None
        self.type: str = "text/plain"
        self.etag: str | None = None
        self.expire_time: datetime | None = None
        self.never_expires: bool = False
        self.last_seen: datetime | None = None
        self.last_parser: PyffParser | None = None  # importing PyffParser in this module causes a loop
        self._infos: deque[ResourceInfo] = deque(maxlen=config.info_buffer_size)
        self.children: deque[Resource] = deque()
        # O(1) url -> index map into ``self.children`` so add_child() avoids
        # linear scans when loading directories with hundreds of entity files.
        self._children_by_url: dict[str, int] = {}
        self.trust_info: dict | None = None
        self.md_sources: dict | None = None
        self._setup()

    def _setup(self):
        if self.url is not None:
            if "://" not in self.url:
                pth = os.path.abspath(self.url)
                if os.path.isdir(pth):
                    self.url = f"dir://{pth}"
                elif os.path.isfile(pth) or os.path.isabs(self.url):
                    # Escape the path, as for files found in a directory: '#', '?' and '%' are URL syntax.
                    self.url = f"file://{urlescape(pth)}"

            if self.url.startswith('file://') or self.url.startswith('dir://'):
                self.never_expires = True

        self.lock = Lock()

    def __getstate__(self):
        raise ValueError("this object should not be pickled")

    def __setstate__(self, state):
        raise ValueError("this object should not be unpickled")

    @property
    def local_copy_fn(self):
        return os.path.join(config.local_copy_dir, urlescape(self.url))

    @property
    def post(
        self,
    ) -> Iterable[Callable]:  # TODO: move classes to make this work -> List[Union['Lambda', 'PipelineCallback']]:
        return self.opts.via

    def add_via(self, callback: Callable) -> None:
        # TODO: move classes to be able to declare callback: Union['Lambda', 'PipelineCallback']
        self.opts.via.append(callback)

    @property
    def cleanup(self) -> Iterable[Callable]:  # TODO: move classes to make this work -> Iterable['PipelineCallback']:
        return self.opts.cleanup

    def __str__(self):
        return "Resource {} expires at {} using ".format(
            self.url if self.url is not None else "(root)", self.expire_time
        ) + ",".join([f"{k}={v}" for k, v in sorted(list(self.opts.model_dump().items()))])

    def reload(self, fail_on_error=False, max_workers=None):
        """Fetch and parse this resource tree, including discovered children.

        The non-strict path runs ``r.parse(url_get)`` for every resource on a
        ``ThreadPoolExecutor`` with a dynamic frontier: children discovered by
        a parse (e.g. per-file resources from a ``dir://`` source, or MDQ
        sub-resources) are submitted as soon as their parent finishes. Fetching
        is I/O-bound and pyuppsala releases the GIL during parse/validate, so
        ``max_workers`` threads genuinely overlap network transfers with
        multi-core XML parsing (the old single Fetcher master thread parsed
        every response serially).

        :param fail_on_error: when True, fetch+parse serially and let the
            first exception propagate (aborts the pipeline).
        :param max_workers: thread count for the parallel path; defaults to
            ``config.worker_pool_size``.
        """
        if max_workers is None:
            max_workers = config.worker_pool_size
        max_workers = max(1, int(max_workers or 1))
        with non_blocking_lock(self.lock):
            if fail_on_error:
                for r in self.walk():
                    r.parse(url_get)
            else:
                # One parse per distinct URL, matching the old ResourceHandler
                # dedupe (its pending dict was keyed by URL).
                seen: set[str] = set()

                # Flag-gated native batch fetch: each frontier round's http(s)
                # URLs are fetched in ONE pyuppsala.fetch_many call (Rust
                # threads, GIL released for the whole batch) and served to
                # parse() through a requests-compatible shim. Fetch failures
                # simply stay out of the map so parse() falls back to url_get,
                # keeping requests' retry/local-backup error semantics.
                use_native = bool(config.use_native_fetcher) and _native_fetch_many is not None
                prefetched: dict[str, _NativeResponse] = {}

                def prefetch(resources: Iterable[Resource]) -> None:
                    if not use_native:
                        return
                    batch = [
                        r
                        for r in resources
                        if r.url
                        and r.url.startswith(('http://', 'https://'))
                        and r.url not in seen
                        and r.url not in prefetched
                    ]
                    if not batch:
                        return
                    # verify_tls is per-resource; batch per flag value so one
                    # Agent config covers each group.
                    for verify in (False, True):
                        urls = [r.url for r in batch if bool(r.opts.verify_tls) == verify]
                        if not urls:
                            continue
                        results = _native_fetch_many(
                            urls,
                            max_threads=max(max_workers, 4),
                            timeout=float(config.request_timeout),
                            verify_tls=verify,
                            retries=3,
                            retry_backoff=0.5,
                            user_agent=f"pyFF/{_pyff_version}",
                        )
                        for u, res in zip(urls, results):
                            if isinstance(res, Exception):
                                log.warning(f'native fetch of {u} failed ({res}); will retry via requests')
                            else:
                                prefetched[u] = _NativeResponse(res)

                def getter(url, verify_tls=False):
                    r = prefetched.pop(url, None)
                    if r is not None:
                        return r
                    return url_get(url, verify_tls)

                def parse_contained(r: Resource) -> deque[Resource]:
                    """Parse one resource; contain failures (log + record on
                    the resource, like ResourceHandler.i_handle) and return
                    its newly discovered children."""
                    try:
                        return r.parse(getter)
                    except BaseException as ex:
                        log.debug(traceback.format_exc())
                        log.error(f'Failed handling resource {r.url}: {ex}')
                        r.info.exception = ex
                        return deque()

                if max_workers <= 1:
                    # Serial BFS: with a single worker an executor adds only
                    # future/queue churn per resource (thousands of resources
                    # for directory sources), so don't pay for one.
                    frontier: deque[Resource] = deque(self.children)
                    prefetch(frontier)
                    while frontier:
                        r = frontier.popleft()
                        if r.url is None or r.url in seen:
                            continue
                        seen.add(r.url)
                        discovered = parse_contained(r)
                        prefetch(discovered)
                        frontier.extend(discovered)
                else:
                    # Parallel dynamic frontier: children discovered by a
                    # parse (per-file resources of a dir:// source, MDQ
                    # sub-resources) are submitted as soon as their parent
                    # finishes. Fetching is I/O-bound and pyuppsala releases
                    # the GIL during parse/validate, so the workers genuinely
                    # overlap network transfers with multi-core XML parsing.
                    # Completions arrive over a queue (O(1) per completion,
                    # no re-arming waiters on the whole pending set).
                    from queue import SimpleQueue

                    done_q: SimpleQueue = SimpleQueue()
                    outstanding = 0
                    with ThreadPoolExecutor(
                        max_workers=max_workers, thread_name_prefix='pyff-load'
                    ) as pool:

                        def submit(resources: Iterable[Resource]) -> None:
                            nonlocal outstanding
                            resources = list(resources)
                            # Batch-fetch this round's remote URLs before
                            # handing them to workers (one GIL-free native
                            # call for the whole round).
                            prefetch(resources)
                            for r in resources:
                                if r.url is not None and r.url not in seen:
                                    seen.add(r.url)
                                    outstanding += 1
                                    fut = pool.submit(parse_contained, r)
                                    fut.add_done_callback(done_q.put)

                        submit(self.children)
                        while outstanding:
                            fut = done_q.get()
                            outstanding -= 1
                            # parse_contained never raises, so result() is safe.
                            submit(fut.result())
            self.notify()

    def __len__(self):
        return len(self.children)

    def __iter__(self):
        return self.walk()

    def __eq__(self, other):
        return self.url == other.url

    def __contains__(self, item):
        return item in self.children

    def walk(self):
        if self.url is not None:
            yield self
        for c in self.children:
            yield from c.walk()

    def is_expired(self) -> bool:
        if self.never_expires or self.expire_time is None:
            return False
        return self.expire_time < utc_now()

    def is_valid(self) -> bool:
        return not self.is_expired() and self.last_seen is not None and self.last_parser is not None

    def add_info(self) -> ResourceInfo:
        info = ResourceInfo(resource=self.url)
        self._infos.append(info)
        return info

    def _replace(self, r: Resource) -> None:
        for i in range(len(self.children)):
            if self.children[i].url == r.url:
                self.children[i] = r
                return
        raise ValueError(f"Resource {r.url} not present - use add_child")

    def _sync_children_index(self) -> None:
        """Rebuild ``_children_by_url`` if ``self.children`` was mutated externally."""
        if len(self._children_by_url) != len(self.children):
            self._children_by_url = {c.url: i for i, c in enumerate(self.children)}

    def add_child(self, url: str, opts: ResourceOpts) -> Resource:
        """
        Spent 3 man days. Make sure to make a deep copy of opts.

        """
        r = Resource(url, opts)
        self._sync_children_index()
        idx = self._children_by_url.get(r.url)
        if idx is not None and idx < len(self.children) and self.children[idx].url == r.url:
            # Guard DEBUG formatting because ``repr(self)`` / ``repr(r)`` is expensive
            # on large directory parents with hundreds of children.
            if log.isEnabledFor(logging.DEBUG):
                log.debug(f'\n\n{self}:\nURL {url}\nReplacing child {r}')
            self.children[idx] = r
        else:
            if log.isEnabledFor(logging.DEBUG):
                log.debug(f'\n\n{self}:\nURL {url}\nAdding child {r}')
                if not r.opts.via:
                    log.debug('Empty Via')
            self._children_by_url[r.url] = len(self.children)
            self.children.append(r)

        return r

    @property
    def name(self) -> str | None:
        if self.opts.alias:
            return self.opts.alias
        return self.url

    @property
    def info(self) -> ResourceInfo:
        if self._infos is None or not self._infos:
            return ResourceInfo(resource=self.url)
        else:
            return self._infos[-1]

    def load_backup(self) -> str | None:
        if config.local_copy_dir is None:
            return None

        try:
            res = resource_string(self.local_copy_fn)
            if isinstance(res, bytes):
                return res.decode('utf-8')
            return res
        except OSError as ex:
            log.warning(
                f"Caught an exception trying to load local backup for {self.url} via {self.local_copy_fn}: {ex}"
            )
            return None

    def save_backup(self, data: str | None) -> None:
        if config.local_copy_dir is not None:
            try:
                safe_write(self.local_copy_fn, data, True)
            except OSError as ex:
                log.warning(f"unable to save backup copy of {self.url}: {ex}")

    def load_resource(self, getter: Callable[[str], Response]) -> tuple[str | None, int, ResourceInfo]:
        data: str | None = None
        status: int = 500
        info = self.add_info()
        verify_tls = self.opts.verify_tls

        log.debug(f"Loading resource {self.url}")

        if not self.url:
            log.error(f'No URL for resource {self}')
            return data, status, info

        try:
            r = getter(self.url, verify_tls)

            info.http_headers = dict(r.headers)
            log.debug(
                "got status_code={:d}, encoding={} from_cache={} from {}".format(
                    r.status_code, r.encoding, getattr(r, "from_cache", False), self.url
                )
            )
            status = r.status_code
            info.reason = r.reason

            if r.ok:
                # Pass raw UTF-8/ASCII bytes through for non-directory feeds so
                # bytes-capable XML parsers (SAMLMetadataResourceParser) parse
                # directly from bytes without decoding to str and re-encoding.
                raw = r.content
                enc = (r.encoding or '').lower().replace('_', '-')
                if (
                    isinstance(raw, bytes)
                    and not self.url.startswith('dir://')
                    and enc in ('', 'utf-8', 'utf8', 'ascii')
                ):
                    data = raw
                else:
                    data = r.text
                _etag = r.headers.get('ETag', None)
                if not _etag:
                    # Hash raw bytes directly when available to avoid encoding ``r.text``.
                    _etag = hex_digest(raw if isinstance(raw, bytes) else data, 'sha256')
                self.etag = _etag
            elif self.local_copy_fn is not None:
                log.warning(
                    f"Got status={r.status_code:d} while getting {self.url}. Attempting fallback to local copy."
                )
                data = self.load_backup()
                if data is not None and len(data) > 0:
                    info.reason = f"Retrieved from local cache because status: {status} != 200"
                    status = 218

            info.status_code = str(status)

        except OSError as ex:
            if self.local_copy_fn is not None:
                log.warning(f"caught exception from {self.url} - trying local backup: {ex}")
                data = self.load_backup()
                if data is not None and len(data) > 0:
                    info.reason = f"Retrieved from local cache because exception: {ex}"
                    status = 218
            if data is None or not len(data) > 0:
                raise ex  # propagate exception if we can't find a backup

        if data is None or not len(data) > 0:
            raise ResourceException(f"failed to fetch {self.url} (status: {status:d})")

        info.state = ResourceLoadState.Fetched

        return data, status, info

    def parse(self, getter: Callable[[str], Response]) -> deque[Resource]:
        data, status, info = self.load_resource(getter)

        if not data:
            raise ResourceException(f'Nothing to parse when loading resource {self}')

        info.state = ResourceLoadState.Parsing
        # local import to avoid circular import
        from pyff.parse import parse_resource

        info.parser_info = parse_resource(self, data)

        if status != 218:  # write backup unless we just loaded from backup
            self.last_seen = utc_now().replace(microsecond=0)
            self.save_backup(data)

        info.state = ResourceLoadState.Parsed
        if self.t is not None:
            if self.post:
                for cb in self.post:
                    if self.t is not None:
                        n_t = cb(self.t, self.opts.model_dump())
                        if n_t is None:
                            log.warn(f'callback did not return anything when parsing {self.url} {info}')
                        self.t = n_t

            if self.is_expired():
                info.expired = True
                raise ResourceException(f"Resource at {self.url} expired on {self.expire_time}")
            else:
                info.expired = False

            if info.parser_info:
                for eid, error in list(info.parser_info.validation_errors.items()):
                    log.error(error)
        else:
            log.debug(f'Parser did not produce anything (probably ok) when parsing {self.url} {info}')

        info.state = ResourceLoadState.Ready

        return self.children

    def global_trust_info(self):
        trust_info = {}
        for r in self.walk():
            if r.url and r.trust_info is not None:
                trust_info[r.url] = r.trust_info['profiles']
        return trust_info

    def global_md_sources(self):
        from pyff.samlmd import SAMLParserInfo

        md_sources = defaultdict(list)
        for r in self.walk():
            if r.url:
                for info in r._infos:
                    if isinstance(info.parser_info, SAMLParserInfo):
                        for entity_id in info.parser_info.entities:
                            md_sources[entity_id].append(r.url)
        return md_sources

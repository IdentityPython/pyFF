import hashlib
import ipaddress
import json
import operator
import os
import re
import shutil
import time
from copy import deepcopy
from datetime import datetime, timedelta
from io import BytesIO
from threading import ThreadError

from cachetools.func import ttl_cache

from pyff import merge_strategies
from pyff.constants import ATTRS, ATTRS_INV, NS, config
from pyff.logs import get_log
from pyff.resource import IconHandler
from pyff.samlmd import (
    EntitySet,
    discojson,
    entitiesdescriptor,
    entity_attribute_dict,
    entity_icon_url,
    entity_simple_info,
    entity_simple_summary,
    find_entity,
    find_merge_strategy,
    iter_entities,
    object_id,
)
from pyff.utils import (
    LRUProxyDict,
    avg_domain_distance,
    b2u,
    dumptree,
    hash_id,
    hex_digest,
    is_past_ttl,
    is_text,
    load_callable,
    parse_xml,
    redis,
    root,
)

log = get_log(__name__)

DINDEX = ('sha1', 'sha256', 'null')
# Precomputed Clark-notation tag names and regex for the common role/child XPath fast path.
_MD_ENTITY_DESCRIPTOR = f"{{{NS['md']}}}EntityDescriptor"
_MD_ENTITIES_DESCRIPTOR = f"{{{NS['md']}}}EntitiesDescriptor"
_SIMPLE_MD_CHILD_XP = re.compile(r'^//md:EntityDescriptor\[md:([A-Za-z_][\w.-]*)\]$')
# Lazily populated cache of redis_collections-backed wrapper classes so CLI and
# MemoryStore runs avoid importing redis_collections/redis at module load time.
_REDIS_COLLECTION_CLASSES = None


def _get_redis_collection_classes():
    """Lazily define and cache the Redis-backed collection wrapper classes.

    Deferring ``from redis_collections import Dict, Set`` until a Redis store
    is actually constructed avoids startup import overhead for the default
    in-memory store.
    """
    global _REDIS_COLLECTION_CLASSES
    if _REDIS_COLLECTION_CLASSES is None:
        from redis_collections import Dict, Set

        class StringSet(Set):
            _pickle = Unpickled._pickle
            _unpickle = Unpickled._unpickle
            _pickle_3 = _pickle
            _unpickle_3 = _unpickle
            _pickle_value = _pickle
            _unpickle_value = _unpickle
            _pickle_key = _pickle
            _unpickle_key = _unpickle

        class StringDict(Dict):
            _pickle = Unpickled._pickle
            _unpickle = Unpickled._unpickle
            _pickle_3 = _pickle
            _unpickle_3 = _unpickle
            _pickle_value = _pickle
            _unpickle_value = _unpickle
            _pickle_key = _pickle
            _unpickle_key = _unpickle

        class JSONDict(Dict):
            _pickle_key = Unpickled._pickle
            _unpickle_key = Unpickled._unpickle

            def _pickle(self, x):
                return json.dumps(x)

            def _unpickle(self, x):
                return json.loads(b2u(x))

            _pickle_3 = _pickle
            _unpickle_3 = _unpickle
            _pickle_value = _pickle
            _unpickle_value = _unpickle

        class XMLDict(Dict):
            _pickle_key = Unpickled._pickle
            _unpickle_key = Unpickled._unpickle

            def _pickle(self, data):
                return dumptree(data)

            def _unpickle(self, pickled_data):
                return root(parse_xml(BytesIO(pickled_data)))

            _pickle_3 = _pickle
            _unpickle_3 = _unpickle
            _pickle_value = _pickle
            _unpickle_value = _unpickle

        _REDIS_COLLECTION_CLASSES = {
            'StringSet': StringSet,
            'StringDict': StringDict,
            'JSONDict': JSONDict,
            'XMLDict': XMLDict,
        }
    return _REDIS_COLLECTION_CLASSES


def __getattr__(name):
    """Preserve backwards-compatible module-level imports of Redis collection classes."""
    if name in ('StringSet', 'StringDict', 'JSONDict', 'XMLDict'):
        return _get_redis_collection_classes()[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def make_store_instance(*args, **kwargs):
    new_store = load_callable(config.store_class)
    return new_store(*args, **kwargs)


def make_icon_store_instance(*args, **kwargs):
    new_store = load_callable(config.icon_store_class)
    return new_store(*args, **kwargs)


class Unpickled:
    def _pickle(self, data):
        return data

    def _unpickle(self, data):
        return data


class IconStore:
    def __init__(self):
        pass

    def size(self):
        raise NotImplementedError()

    def lookup(self, uri):
        raise NotImplementedError()

    def update(self, uri, img, info=None):
        raise NotImplementedError()

    def reset(self):
        raise NotImplementedError()

    def is_valid(self, url):
        return True

    def __call__(self, *args, **kwargs):
        watched = kwargs.pop('watched', None)
        scheduler = kwargs.pop('scheduler', None)
        log.debug(f"about to schedule icon refresh on {self} using {scheduler.state}")
        if watched is not None and scheduler is not None:
            urls = []
            for r in watched.walk():
                log.debug(f"looking at {r.url}")
                if r.t is not None:
                    for e in iter_entities(r.t):
                        ico = entity_icon_url(e)
                        if ico is not None and 'url' in ico and not ico['url'].startswith('data:'):
                            urls.append(ico)
            if config.load_icons_async:
                now = datetime.now()
                start = now + timedelta(seconds=20)
                job = scheduler.add_job(
                    IconStore._load_icons,
                    args=[self, urls],
                    id="load_icons",
                    next_run_time=start,
                    name="load_icons",
                    max_instances=1,
                    coalesce=False,
                )
                log.debug(job)
            else:
                self._load_icons(urls)

    def _load_icons(self, urls):
        tbs = []
        for u in [ico['url'] for ico in urls]:
            if not self.is_valid(u):
                tbs.append(u)

        log.debug(f"fetching {len(tbs)} icons")
        if len(tbs) > 0:
            icon_handler = IconHandler(icon_store=self, name="Icons")
            icon_handler.schedule(tbs)
            try:
                icon_handler.done.acquire()
                icon_handler.done.wait()
            finally:
                icon_handler.done.release()
            icon_handler.fetcher.stop()
            icon_handler.fetcher.join()


class MemoryIconStore(IconStore):
    def __init__(self):
        super().__init__()
        self.icons = {}

    def lookup(self, uri):
        return self.icons.get(uri, None)

    def update(self, uri, img, info=None):
        self.icons[uri] = img

    def reset(self):
        self.icons = {}

    def size(self):
        return len(self.icons)


class RedisIconStore(IconStore):
    def __init__(self, **kwargs):
        super().__init__()
        self._name = kwargs.pop('name', config.store_name)
        self._redis = kwargs.pop('redis', redis())
        clear = bool(kwargs.pop('clear', config.store_clear))
        self._setup()
        if clear:
            self.reset()

    def _setup(self):
        if not self._redis:
            self._redis = redis()  # XXX test cases won't get correctly unpicked because of this
        JSONDict = _get_redis_collection_classes()['JSONDict']
        self.icons = LRUProxyDict(
            JSONDict(key=f"{self._name}_icons", redis=self._redis, writeback=True), maxsize=config.cache_size
        )

    def lookup(self, uri):
        nfo = self.icons.get(uri, None)
        if nfo is not None and 'data' in nfo:
            return nfo['data']
        return None

    def is_valid(self, url):
        nfo = self.icons.get(url, None)
        if nfo is None or 'last_seen' not in nfo or is_past_ttl(int(nfo['last_seen']), ttl=config.cache_ttl_icons):
            return False
        return True

    def update(self, uri, img, info=None):
        self.icons[uri] = dict(data=img, info=info, last_seen=int(time.time()))

    def __getstate__(self):
        return dict(_name=self._name, _redis=None)

    def __setstate__(self, state):
        state.setdefault('_redis', None)
        self.__dict__.update(state)
        self._setup()

    def reset(self):
        self._redis.delete(f"{self._name}_icons")

    def size(self):
        return len(self.icons)


class SAMLStoreBase:
    def lookup(self, key):
        raise NotImplementedError()

    def __iter__(self):
        for e in self.lookup("entities"):
            log.debug("**** yield entityID={}".format(e.get('entityID')))
            yield e

    def size(self, a=None, v=None):
        raise NotImplementedError()

    def collections(self):
        raise NotImplementedError()

    def update(self, t, tid=None, etag=None, lazy=True):
        raise NotImplementedError()

    def reset(self):
        raise NotImplementedError()

    def entity_ids(self):
        return {e.get('entityID') for e in self.lookup('entities')}

    def _select(self, member=None):
        if member is None:
            member = "entities"

        if is_text(member):
            if '!' in member:
                (src, xp) = member.split("!")
                if len(src) == 0:
                    src = None
                return self.select(src, xp=xp)

        log.debug(f"calling store lookup {member}")
        return self.lookup(member)

    def __call__(self, *args, **kwargs):
        watched = kwargs.pop('watched', None)
        scheduler = kwargs.pop('scheduler', None)
        if watched is not None and scheduler is not None:
            is_mem = isinstance(self, MemoryStore)
            covered_children = set()
            for r in watched.walk():
                if is_mem and id(r) in covered_children:
                    # Entity was already copied & indexed as part of its parent
                    # directory aggregate; only register its collection alias if any.
                    if r.t is not None and r.name is not None:
                        self.md[r.name] = [e.get('entityID') for e in iter_entities(r.t)]
                    continue
                r_validated = False
                if r.t is None and len(r.children) > 0:
                    valid_children = [c for c in r.children if c.t is not None]
                    # Skip re-validating the parent aggregate when every child
                    # already passed XSD validation on load and had no ``post``
                    # pipeline callbacks that could have mutated its XML.
                    already_validated = bool(valid_children) and all(
                        c.opts.validate_schema and not c.post for c in valid_children
                    )
                    r.t = entitiesdescriptor(
                        [c.t for c in valid_children],
                        name=r.name,
                        validate=not already_validated,
                        filter_invalid=True,
                    )
                    r_validated = r.t is not None
                    if is_mem and r.t is not None:
                        # Record children covered by this parent aggregate so
                        # MemoryStore skips re-cloning & re-indexing each child
                        # individually later in the walk.
                        covered_children.update(id(c) for c in valid_children)
                elif r.t is not None:
                    r_validated = bool(r.opts.validate_schema and not r.post)
                if r.t is not None:
                    if is_mem:
                        self.update(r.t, tid=r.name, etag=r.etag, _validated=r_validated)
                    else:
                        self.update(r.t, tid=r.name, etag=r.etag)
                else:
                    log.debug(f'Nothing to update for resource {r.name} with {len(r.children)} children')

    def select(self, member, xp=None):
        """
        Select a set of metadata elements and return an EntityDescriptor with the result of the select.

        :param member: A selector (cf below)
        :type member: basestring
        :param xp: An optional xpath filter
        :type xp: basestring
        :return: An interable of EntityDescriptor elements
        :rtype: etree.Element


        **Selector Syntax**

            - selector "+" selector
            - [sourceID] "!" xpath
            - attribute=value or {attribute}value
            - entityID
            - source (typically @Name from an EntitiesDescriptor set but could also be an alias)

        The first form results in the intersection of the results of doing a lookup on the selectors. The second form
        results in the EntityDescriptor elements from the source (defaults to all EntityDescriptors) that match the
        xpath expression. The attribute-value forms resuls in the EntityDescriptors that contain the specified entity
        attribute pair. If non of these forms apply, the lookup is done using either source ID (normally @Name from
        the EntitiesDescriptor) or the entityID of single EntityDescriptors. If member is a URI but isn't part of
        the metadata repository then it is fetched an treated as a list of (one per line) of selectors. If all else
        fails an empty list is returned.
        """
        res = self._select(member)
        if hasattr(res, 'tag'):
            res = [res]
        elif hasattr(res, '__iter__'):
            res = list(res)

        if xp is None:
            return res
        else:
            log.debug("filtering %d entities using xpath %s" % (len(res), xp))
            # Fast path for the common SAML role/child-element XPath selector
            # ``//md:EntityDescriptor[md:<ChildTag>]``: test each EntityDescriptor
            # directly instead of deep-copying all entities into a throwaway
            # aggregate tree just to run XPath over it.
            m = _SIMPLE_MD_CHILD_XP.match(xp.strip())
            if m is not None and all(e.tag == _MD_ENTITY_DESCRIPTOR for e in res):
                child_clark = f"{{{NS['md']}}}{m.group(1)}"
                res = [e for e in res if e.find(child_clark) is not None]
                log.debug("got %d entities after filtering" % len(res))
                return res
            # Throwaway wrapper used solely to evaluate ``xp``; skip schema validation.
            t = entitiesdescriptor(res, 'dummy', lookup_fn=self.lookup, validate=False)
            if t is None:
                return []
            res = root(t).xpath(xp, namespaces=NS, smart_strings=False)
            log.debug("got %d entities after filtering" % len(res))
            return res

    def merge(self, t, nt, strategy=merge_strategies.replace_existing, strategy_name=None):
        """
        :param t: The EntitiesDescriptor element to merge *into*
        :param nt:  The EntitiesDescriptor element to merge *from*
        :param strategy: A callable implementing the merge strategy pattern
        :param strategy_name: The name of a strategy to import. Overrides the callable if present.
        :return:

        Two EntitiesDescriptor elements are merged - the second into the first. For each element
        in the second collection that is present (using the @entityID attribute as key) in the
        first the strategy callable is called with the old and new EntityDescriptor elements
        as parameters. The strategy callable thus must implement the following pattern:

        :old_e: The EntityDescriptor from t
        :e: The EntityDescriptor from nt
        :return: A merged EntityDescriptor element

        Before each call to strategy old_e is removed from the MDRepository index and after
        merge the resultant EntityDescriptor is added to the index before it is used to
        replace old_e in t.
        """
        if strategy_name is not None:
            strategy = find_merge_strategy(strategy_name)

        for e in iter_entities(nt):
            entity_id = e.get("entityID")
            # we assume ddup:ed tree
            old_e = find_entity(t, entity_id)
            new = strategy(old_e, e)
            if new is not None:
                self.update(new)

    def search(self, query=None, path=None, entity_filter=None, related=None):
        """
        :param query: A string to search for.
        :param path: The repository collection (@Name) to search in - None for search in all collections
        :param entity_filter: An optional lookup expression used to filter the entries before search is done.
        :param related: an optional '+'-separated list of related domain names for prioritizing search results

        Returns a list of dict's for each EntityDescriptor present in the metadata store such
        that any of the DisplayName, ServiceName, OrganizationName or OrganizationDisplayName
        elements match the query (as in contains the query as a substring).

        The dict in the list contains three items:

        :title: A displayable string, useful as a UI label
        :value: The entityID of the EntityDescriptor
        :id: A sha1-ID of the entityID - on the form {sha1}<sha1-hash-of-entityID>
        """

        match_query = bool(len(query) > 0)

        if isinstance(query, str):
            query = [query.lower()]

        def _strings(elt):
            lst = []
            for attr in [
                './/{{{}}}UIInfo/{{{}}}DisplayName'.format(NS['mdui'], NS['mdui']),
                './/{{{}}}ServiceName'.format(NS['md']),
                './/{{{}}}OrganizationDisplayName'.format(NS['md']),
                './/{{{}}}OrganizationName'.format(NS['md']),
                './/{{{}}}UIInfo/{{{}}}Keywords'.format(NS['mdui'], NS['mdui']),
                './/{{{}}}Scope'.format(NS['shibmd']),
            ]:
                lst.extend([s.text for s in elt.iterfind(attr)])
            lst.append(elt.get('entityID'))
            return [item for item in lst if item is not None]

        def _ip_networks(elt):
            return [ipaddress.ip_network(x.text) for x in elt.iter('{{{}}}IPHint'.format(NS['mdui']))]

        def _match(qq, elt):
            for q in qq:
                q = q.strip()
                if ':' in q or '.' in q:
                    try:
                        nets = _ip_networks(elt)
                        for net in nets:
                            if ipaddress.ip_address(q) in net:
                                return net
                    except ValueError:
                        pass

                if q is not None and len(q) > 0:
                    tokens = _strings(elt)
                    for tstr in tokens:
                        if q in tstr.lower():
                            return tstr

            return None

        f = []
        if path is not None and path not in f:
            f.append(path)
        if entity_filter is not None and entity_filter not in f:
            f.append(entity_filter)
        mexpr = None
        if f:
            mexpr = "+".join(f)

        log.debug(f"match using '{mexpr}'")
        res = []
        for e in self.lookup(mexpr):
            d = None
            if match_query:
                m = _match(query, e)
                if m is not None:
                    d = entity_simple_summary(e)
                    _ll = d['title'].lower()
                    d['matched'] = m
            else:
                d = entity_simple_summary(e)

            if d is not None:
                if related is not None:
                    d['ddist'] = avg_domain_distance(related, d['domains'])
                else:
                    d['ddist'] = 0

                res.append(d)

        res.sort(key=operator.itemgetter('title'))
        res.sort(key=operator.itemgetter('ddist'), reverse=True)

        return res


class EmptyStore(SAMLStoreBase):
    def lookup(self, key):
        return list()

    def __init__(self, *args, **kwargs):
        pass

    def update(self, *args, **kwargs):
        return 0

    def size(self, **kwargs):
        return 0

    def collections(self):
        return []

    def reset(self):
        pass

    def entity_ids(self):
        return set()

    def select(self, **kwargs):
        return list()

    def search(self, **kwargs):
        return list()

    def merge(self, *args, **kwargs):
        return list()


class RedisWhooshStore(SAMLStoreBase):  # TODO: This needs a gc mechanism for keys (uuids)
    def json_dict(self, name):
        JSONDict = _get_redis_collection_classes()['JSONDict']
        return LRUProxyDict(
            JSONDict(key=f'{self._name}_{name}', redis=self._redis, writeback=True), maxsize=config.cache_size
        )

    def xml_dict(self, name):
        XMLDict = _get_redis_collection_classes()['XMLDict']
        return LRUProxyDict(
            XMLDict(key=f'{self._name}_{name}', redis=self._redis, writeback=True), maxsize=config.cache_size
        )

    def __init__(self, *args, **kwargs):
        self._dir = kwargs.pop('directory', '.whoosh')
        clear = bool(kwargs.pop('clear', config.store_clear))
        self._name = kwargs.pop('name', config.store_name)
        self._redis = kwargs.pop('redis', redis())
        if clear:
            shutil.rmtree(self._dir)
        now = datetime.now()
        self._last_index_time = now
        self._last_modified = now
        self._setup()
        if clear:
            self.reset()

    def _setup(self):
        # Defer whoosh imports until RedisWhooshStore is actually instantiated.
        from whoosh.fields import ID, KEYWORD, NGRAMWORDS, Schema
        from whoosh.filedb.filestore import FileStorage

        self._redis = getattr(self, '_redis', None)
        if not self._redis:
            self._redis = redis()  # XXX test cases won't get correctly unpicked because of this
        self.schema = Schema(content=NGRAMWORDS(stored=False))
        self.schema.add("object_id", ID(stored=True, unique=True))
        self.schema.add("entity_id", ID(stored=True, unique=True))
        self.schema.add('sha1', ID(stored=True, unique=True))
        for a in list(ATTRS.keys()):
            self.schema.add(a, KEYWORD())
        self.objects = self.xml_dict('objects')
        self.parts = self.json_dict('parts')
        self.storage = FileStorage(os.path.join(self._dir, self._name))
        try:
            self.index = self.storage.open_index(schema=self.schema)
        except BaseException as ex:
            log.warning(ex)
            self.storage.create()
            self.index = self.storage.create_index(self.schema)
            self._reindex()

    def __getstate__(self):
        state = dict()
        for p in ('_dir', '_name', '_last_index_time', '_last_modified'):
            state[p] = getattr(self, p)
        return state

    def __setstate__(self, state):
        self.__dict__.update(state)
        self._setup()

    def __call__(self, *args, **kwargs):
        watched = kwargs.pop('watched', None)
        scheduler = kwargs.pop('scheduler', None)
        if watched is not None and scheduler is not None:
            super().__call__(watched=watched, scheduler=scheduler)
            log.debug(f"indexing using {scheduler}")
            if scheduler is not None:  # and self._last_modified > self._last_index_time and :
                scheduler.add_job(
                    RedisWhooshStore._reindex,
                    args=[self],
                    max_instances=1,
                    coalesce=True,
                    misfire_grace_time=2 * config.update_frequency,
                )

    def _reindex(self):
        log.debug("indexing the store...")
        self._last_index_time = datetime.now()
        seen = set()
        refs = {b2u(s) for s in self.objects.keys()}
        parts = self.parts.values()
        for ref in refs:
            for part in parts:
                if ref in part['items']:
                    seen.add(ref)

        ix = self.storage.open_index()
        lock = ix.lock("reindex")
        try:
            log.debug("waiting for index lock")
            lock.acquire(True)
            log.debug("got index lock")
            with ix.writer() as writer:
                for ref in refs:
                    if ref not in seen:
                        log.debug(f"removing unseen ref {ref}")
                        del self.objects[ref]
                        del self.parts[ref]

                log.debug("updating index")
                for e in self.objects.values():
                    info = self._index_prep(entity_simple_info(e))
                    ref = object_id(e)
                    writer.add_document(object_id=ref, **info)

                from whoosh.writing import CLEAR

                writer.mergetype = CLEAR
        finally:
            try:
                log.debug("releasing index lock")
                lock.release()
            except ThreadError as _ex:
                pass

    def dump(self):
        ix = self.storage.open_index()
        from whoosh.query import Every

        with ix.searcher() as searcher:
            for result in searcher.search(Every('object_id')):
                print(result)

    def _index_prep(self, info):
        res = dict()
        if 'entity_attributes' in info:
            for a, v in list(info.pop('entity_attributes').items()):
                info[a] = v

        content = " ".join(
            filter(
                lambda x: x is not None,
                [info.get(x, '') for x in ('service_name', 'title', 'domain', 'keywords', 'scopes')],
            )
        )
        res['content'] = content.strip()
        for a, v in info.items():
            k = a
            if a in ATTRS_INV:
                k = ATTRS_INV[a]

            if k in self.schema.names():
                if type(v) in (list, tuple):
                    res[k] = " ".join([vv.lower() for vv in v])
                elif type(v) in (str,):
                    res[k] = info[a].lower()
        res['sha1'] = hash_id(info['entity_id'], prefix=False)
        return res

    def update(self, t, tid=None, etag=None, lazy=True):
        relt = root(t)
        assert relt is not None

        if relt.tag == "{{{}}}EntityDescriptor".format(NS['md']):
            ref = object_id(relt)
            parts = None
            if ref in self.parts:
                parts = self.parts[ref]
            if etag is not None and (parts is None or parts.get('etag', None) != etag):
                self.parts[ref] = {'id': relt.get('entityID'), 'etag': etag, 'count': 1, 'items': [ref]}
                self.objects[ref] = relt
                self._last_modified = datetime.now()
        elif relt.tag == "{{{}}}EntitiesDescriptor".format(NS['md']):
            if tid is None:
                tid = relt.get('Name')
            if etag is None:
                etag = hex_digest(dumptree(t, pretty_print=False), 'sha256')
            parts = None
            if tid in self.parts:
                parts = self.parts[tid]
            if parts is None or parts.get('etag', None) != etag:
                items = set()
                for e in iter_entities(t):
                    ref = object_id(e)
                    items.add(ref)
                    self.objects[ref] = e
                self.parts[tid] = {'id': tid, 'count': len(items), 'etag': etag, 'items': list(items)}
                self._last_modified = datetime.now()

        if not lazy:
            self._reindex()

    @ttl_cache(ttl=config.cache_ttl, maxsize=config.cache_size)
    def collections(self):
        return [b2u(ref) for ref in self.parts.keys()]

    def reset(self):
        for k in ('{}_{}'.format(self._name, 'parts'), '{}_{}'.format(self._name, 'objects')):
            self._redis.delete('{}_{}'.format(self._name, 'parts'))
            self._redis.delete('{}_{}'.format(self._name, 'objects'))

    def size(self, a=None, v=None):
        if a is None:
            return len(self.objects.keys())
        elif a is not None and v is None:
            return len(self.attribute(a))
        else:
            return len(self.lookup(f"{a!s}={v!s}"))

    def _attributes(self):
        ix = self.storage.open_index()
        with ix.reader() as reader:
            for n in reader.indexed_field_names():
                if n in ATTRS:
                    yield b2u(ATTRS[n])

    def attributes(self):
        return b2u(list(self._attributes()))

    def attribute(self, a):
        if a in ATTRS_INV:
            n = ATTRS_INV[a]
            ix = self.storage.open_index()
            with ix.searcher() as searcher:
                return b2u(list(searcher.lexicon(n)))
        else:
            return []

    def _prep_key(self, key):
        # import pdb; pdb.set_trace()
        key = key.strip('+')
        key = key.replace('+', ' AND ')
        key = key.replace('-', ' AND NOT ')
        for uri, a in list(ATTRS_INV.items()):
            key = key.replace(uri, a)
        key = f" {key!s} "
        key = re.sub(r"([^=]+)=(\S+)", "\\1:\\2", key)
        key = re.sub(r"{([^}]+)}(\S+)", "\\1:\\2", key)
        key = key.strip()

        return key

    def _entities(self):
        lst = set()
        for ref_data in self.parts.values():
            for ref in ref_data['items']:
                e = self.objects.get(ref, None)
                if e is not None:
                    lst.add(e)

        return b2u(list(lst))

    @ttl_cache(ttl=config.cache_ttl, maxsize=config.cache_size)
    def lookup(self, key):
        if key == 'entities' or key is None:
            return self._entities()

        bkey = key.encode('latin-1')
        if bkey in self.objects:
            return [self.objects.get(bkey)]

        if bkey in self.parts:
            res = []
            part = self.parts.get(bkey)
            for item in part['items']:
                res.extend(self.lookup(item))
            return res

        from whoosh.qparser import QueryParser

        key = self._prep_key(key)
        qp = QueryParser("object_id", schema=self.schema)
        q = qp.parse(key)
        lst = set()
        with self.index.searcher() as searcher:
            results = searcher.search(q, limit=None)
            for result in results:
                e = self.objects.get(result['object_id'], None)
                if e is not None:
                    lst.add(e)

        return b2u(list(lst))

    @ttl_cache(ttl=config.cache_ttl, maxsize=config.cache_size)
    def search(self, query=None, path=None, entity_filter=None, related=None):
        from whoosh.qparser import MultifieldParser

        if entity_filter:
            query = f"{query!s} AND {entity_filter!s}"
        query = self._prep_key(query)
        qp = MultifieldParser(['content', 'domain'], schema=self.schema)
        q = qp.parse(query)
        lst = set()
        with self.index.searcher() as searcher:
            results = searcher.search(q, limit=None)
            log.debug(results)
            for result in results:
                lst.add(result['object_id'])

        res = list()
        for ref in lst:
            e = self.objects.get(ref, None)
            if e is not None:
                res.append(discojson(e))
        return res


class MemoryStore(SAMLStoreBase):
    def __init__(self, *args, **kwargs):
        self.md = dict()
        self.index = dict()
        self.entities = dict()
        # Tracks whether every entity stored so far came from a schema-validated
        # source; allows ``select`` to skip redundant re-validation of the whole
        # aggregate when True.
        self._all_validated = True

        for hn in DINDEX:
            self.index.setdefault(hn, {})
        self.index.setdefault('attr', {})

    def __str__(self):
        return repr(self.index)

    def size(self, a=None, v=None):
        if a is None:
            return len(self.entities)
        elif a is not None and v is None:
            return len(list(self.index.setdefault('attr', {}).setdefault(a, {}).keys()))
        else:
            return len(self.index.setdefault('attr', {}).setdefault(a, {}).get(v, []))

    def attributes(self):
        return list(self.index.setdefault('attr', {}).keys())

    def attribute(self, a):
        return list(self.index.setdefault('attr', {}).setdefault(a, {}).keys())

    def _modify(self, entity, modifier):
        """Apply *modifier* (``"add"``, ``"discard"``, or an EntitySet method name) across all indexes."""
        if modifier == "add":
            self._index(entity)
        elif modifier == "discard":
            self._unindex(entity)
        else:
            def _m(idx, vv):
                eset = idx.get(vv)
                if eset is None:
                    eset = EntitySet()
                    idx[vv] = eset
                getattr(eset, modifier)(entity)

            for hn in DINDEX:
                _m(self.index[hn], hash_id(entity, hn, False))

            attr_idx = self.index.setdefault('attr', {})
            for attr, values in entity_attribute_dict(entity).items():
                vidx = attr_idx.setdefault(attr, {})
                for v in values:
                    _m(vidx, v)

    def _index(self, entity, entity_id=None):
        """Insert *entity* into the digest (sha1/sha256/null) and attribute indexes.

        Inlines hash computation, ``EntitySet._e`` writes, and reuses *entity_id*
        to avoid per-index ``getattr`` dispatch and repeated XML attribute reads
        across thousands of entities.
        """
        if entity_id is None:
            entity_id = entity.get('entityID')
        # Encode once and share across both SHA-1 and SHA-256 digest indexes.
        eid_bytes = entity_id.encode('utf-8')
        sha1_hex = hashlib.sha1(eid_bytes).hexdigest()
        sha256_hex = hashlib.sha256(eid_bytes).hexdigest()

        idx_sha1 = self.index['sha1']
        eset = idx_sha1.get(sha1_hex)
        if eset is None:
            eset = EntitySet()
            idx_sha1[sha1_hex] = eset
        eset._e[entity_id] = entity

        idx_sha256 = self.index['sha256']
        eset = idx_sha256.get(sha256_hex)
        if eset is None:
            eset = EntitySet()
            idx_sha256[sha256_hex] = eset
        eset._e[entity_id] = entity

        idx_null = self.index['null']
        eset = idx_null.get(entity_id)
        if eset is None:
            eset = EntitySet()
            idx_null[entity_id] = eset
        eset._e[entity_id] = entity

        attr_idx = self.index['attr']
        # entity_attribute_dict already populates ATTRS['role'] with 'idp'/'sp'/'aa',
        # so we don't need separate is_idp()/is_sp() role-indexing passes here.
        for attr, values in entity_attribute_dict(entity, entity_id=entity_id).items():
            vidx = attr_idx.get(attr)
            if vidx is None:
                vidx = {}
                attr_idx[attr] = vidx
            for v in values:
                eset = vidx.get(v)
                if eset is None:
                    eset = EntitySet()
                    vidx[v] = eset
                eset._e[entity_id] = entity

    def _unindex(self, entity, entity_id=None):
        """Remove *entity* from the digest and attribute indexes without allocating empty sets."""
        if entity_id is None:
            entity_id = entity.get('entityID')
        eid_bytes = entity_id.encode('utf-8')

        for idx, key in (
            (self.index['sha1'], hashlib.sha1(eid_bytes).hexdigest()),
            (self.index['sha256'], hashlib.sha256(eid_bytes).hexdigest()),
            (self.index['null'], entity_id),
        ):
            eset = idx.get(key)
            if eset is not None:
                eset._e.pop(entity_id, None)

        attr_idx = self.index['attr']
        for attr, values in entity_attribute_dict(entity, entity_id=entity_id).items():
            vidx = attr_idx.get(attr)
            if vidx is not None:
                for v in values:
                    eset = vidx.get(v)
                    if eset is not None:
                        eset._e.pop(entity_id, None)

    def _get_index(self, a, v):
        if a in DINDEX:
            return self.index[a].get(v, [])
        else:
            idx = self.index['attr'].setdefault(a, {})
            entities = idx.get(v, None)
            if entities is not None:
                return entities
            else:
                m = re.compile(v)
                entities = []
                for value, ents in list(idx.items()):
                    if m.match(value):
                        entities.extend(ents)
                return entities

    def reset(self):
        self.__init__()

    def collections(self):
        return list(self.md.keys())

    def _stored_entity(self, entity):
        """Return a compact store-owned entity subtree.

        pyuppsala element proxies keep their owning document alive. Storing an
        entity directly from a large source aggregate therefore retains the
        whole parsed feed (and its decoded input buffer). A detached clone keeps
        only the entity subtree in the in-memory store.
        """
        return deepcopy(entity)

    def _store_single_cloned(self, stored):
        """Replace and re-index a single already-detached ``EntityDescriptor`` in the store."""
        entity_id = stored.get('entityID')
        old = self.entities.get(entity_id)
        if old is not None:
            self._unindex(old, entity_id=entity_id)
        self._index(stored, entity_id=entity_id)
        self.entities[entity_id] = stored  # TODO: merge?
        return entity_id

    def update(self, t, tid=None, etag=None, lazy=True, _validated=False):
        """Insert or replace entities from ``t`` in the in-memory store.

        :param t: An ``EntityDescriptor`` or ``EntitiesDescriptor`` element/tree.
        :param tid: Optional collection identifier under ``self.md``.
        :param etag: Optional resource ETag (unused by ``MemoryStore``).
        :param lazy: Kept for store-interface compatibility.
        :param _validated: True when *t* is already known to be XSD-valid; any
            unvalidated update clears ``self._all_validated`` so downstream
            ``select`` pipes perform full validation.
        """
        if not _validated:
            self._all_validated = False
        relt = root(t)
        assert relt is not None
        if relt.tag == _MD_ENTITY_DESCRIPTOR:
            stored = self._stored_entity(relt)
            entity_id = self._store_single_cloned(stored)
            if tid is not None:
                self.md[tid] = [entity_id]
        elif relt.tag == _MD_ENTITIES_DESCRIPTOR:
            if tid is None:
                tid = relt.get('Name')
            # Native batch cloning detaches all EntityDescriptors from the feed
            # document in a single Rust pass instead of per-entity Python
            # deepcopy() calls.
            clone_matching = getattr(relt, 'clone_matching_elements', None)
            if clone_matching is not None:
                stored_entities = clone_matching(_MD_ENTITY_DESCRIPTOR)
                lst = [self._store_single_cloned(stored) for stored in stored_entities]
            else:
                lst = []
                for e in iter_entities(t):
                    stored = self._stored_entity(e)
                    lst.append(self._store_single_cloned(stored))
            self.md[tid] = lst

    def lookup(self, key):
        return self._lookup(key)

    def _lookup(self, key):
        if key == 'entities' or key is None:
            return list(self.entities.values())

        if key in self.entities:
            return [self.entities[key]]

        if '+' in key:
            key = key.strip('+')
            # log.debug("lookup intersection of '%s'" % ' and '.join(key.split('+')))
            hits = None
            for f in key.split("+"):
                f = f.strip()
                if hits is None:
                    hits = set(self._lookup(f))
                else:
                    other = self._lookup(f)
                    hits.intersection_update(other)

                if not hits:
                    # log.debug("empty intersection")
                    return []

            if hits is not None and hits:
                return list(hits)
            else:
                return []

        m = re.match("^(.+)=(.+)$", key)
        if m:
            return self._lookup("{{{}}}{}".format(m.group(1), str(m.group(2)).rstrip("/")))

        m = re.match("^{(.+)}(.+)$", key)
        if m:
            res = set()
            for v in str(m.group(2)).rstrip("/").split(';'):
                # log.debug("... adding %s=%s" % (m.group(1),v))
                res.update(self._get_index(m.group(1), v))
            return list(res)

        if key in self.md:
            log.debug("entities list %s: %d" % (key, len(self.md[key])))
            lst = []
            for entityID in self.md[key]:
                lst.extend(self.lookup(entityID))
            log.debug(f"returning {len(lst)} entities")
            return lst

        return []

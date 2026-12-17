import copy
import os
import tempfile
from threading import Thread, current_thread
from unittest import TestCase

from pyff import utils
from pyff.constants import NS, as_list_of_string
from pyff.merge_strategies import remove, replace_existing
from pyff.resource import Resource, ResourceOpts
from pyff.samlmd import entities_list, find_entity
from pyff.utils import (
    Lambda,
    b2u,
    find_matching_files,
    img_to_data,
    is_past_ttl,
    parse_xml,
    resource_filename,
    resource_string,
    root,
    schema,
    url_get,
)


class TestMetadata(TestCase):
    def setUp(self):
        self.datadir = resource_filename('metadata', 'test/data')
        self.xml_source1 = os.path.join(self.datadir, 'test01.xml')
        self.xml_source2 = os.path.join(self.datadir, 'swamid-2.0-test.xml')
        self.t1 = parse_xml(self.xml_source1)
        self.t2 = parse_xml(self.xml_source2)

    def test_merge_replace_bad(self):
        try:
            replace_existing(self.t1, self.t1)
            assert False
        except AttributeError:
            pass

    def test_merge_remove_bad(self):
        try:
            remove(self.t1, self.t1)
            assert False
        except AttributeError:
            pass

    def test_replace_ndn(self):
        idp = find_entity(root(self.t2), 'https://idp.nordu.net/idp/shibboleth')
        assert idp is not None
        idp2 = copy.deepcopy(idp)
        assert idp2 is not None
        for o in idp2.findall(".//{{{}}}OrganizationName".format(NS['md'])):
            o.text = "FOO"
        idp2.set('ID', 'kaka4711')
        replace_existing(idp, idp2)
        idp3 = find_entity(root(self.t2), 'kaka4711', attr='ID')
        assert idp3 is not None
        for o in idp2.findall(".//{{{}}}OrganizationName".format(NS['md'])):
            assert o.text == "FOO"
        remove(idp3, None)
        idp = find_entity(root(self.t2), 'kaka4711', attr='ID')
        assert idp3 is not None

    def test_entities_list(self):
        assert len(list(entities_list(root(self.t2)))) == 1032
        assert len(list(entities_list(None))) == 0


class TestResources(TestCase):
    def test_resource_filename(self):
        assert resource_filename("missing") is None
        assert resource_filename("missing", "gone") is None
        assert os.path.isdir(resource_filename('test'))
        assert os.path.isfile(resource_filename('test/data/empty.txt'))
        assert os.path.isdir(resource_filename('metadata', 'test/data'))
        assert os.path.isfile(resource_filename('empty.txt', 'test/data'))
        assert resource_filename('empty.txt', 'test/data') == resource_filename('test/data/empty.txt')
        tmp = tempfile.NamedTemporaryFile('w').name
        with open(tmp, "w") as fd:
            fd.write("test")

        try:
            assert resource_filename(tmp) == tmp
            (d, fn) = os.path.split(tmp)
            assert resource_filename(fn, d) == tmp
        except OSError as ex:
            raise ex
        finally:
            try:
                os.unlink(tmp)
            except Exception:
                pass

    def test_resource_string(self):
        assert resource_string("missing") is None
        assert resource_string("missing", "gone") is None
        assert resource_string('test/data/empty.txt') == b'empty'
        assert resource_string('empty.txt', 'test/data') == b'empty'
        tmp = tempfile.NamedTemporaryFile('w').name
        with open(tmp, "w") as fd:
            fd.write("test")

        try:
            print(resource_string(tmp))
            assert resource_string(tmp) == 'test'
            (d, fn) = os.path.split(tmp)
            assert resource_string(fn, d) == 'test'
        except OSError as ex:
            raise ex
        finally:
            try:
                os.unlink(tmp)
            except Exception:
                pass


class TestXMLErrors(TestCase):
    def test_strip_warnings(self):
        errors = [':WARNING:', 'other']
        assert utils.xml_error(errors) == 'other'
        assert utils.xml_error(errors, m='other') == 'other'
        # pyuppsala's per-document validation errors don't embed the source, so
        # xml_error now prefixes an error with the source (instead of dropping
        # it) when the source isn't already mentioned -- keeping the detail.
        assert utils.xml_error(errors, m='kaka') == 'kaka: other'


class TestMisc(TestCase):
    def test_b2u(self):
        assert int(b2u(b'1')) == 1
        assert b2u('kaka') == 'kaka'

    def test_cache_fuzz(self):
        import time

        from pyff.constants import config

        config.randomize_cache_ttl = False
        config.cache_ttl = 0
        now = int(time.time())
        assert is_past_ttl(now - 1, ttl=config.cache_ttl)
        assert not is_past_ttl(now, ttl=config.cache_ttl)
        config.cache_ttl = 3
        config.randomize_cache_ttl = True
        assert is_past_ttl(now - 6, ttl=config.cache_ttl)
        assert not is_past_ttl(now, ttl=config.cache_ttl)
        assert is_past_ttl(now - 100, ttl=config.cache_ttl)

    def test_config_lang(self):
        from pyff.constants import config

        assert 'en' in config.langs

    def test_schema(self):
        assert schema()

    def test_schema_100_times(self):
        for i in range(1, 100):
            assert schema()

    def test_schema_threads(self):
        exceptions = dict()
        threads = list()

        def _s(e):
            try:
                schema()
            except BaseException as ex:
                e[current_thread()] = ex

        for i in range(1, 100):
            t = Thread(target=_s, args=[exceptions])
            threads.append(t)
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        for e in exceptions:
            print(e)
        assert len(exceptions) == 0


class TestLambda(TestCase):
    def test_lambda(self):
        def _cb(*args, **kwargs):
            assert args[0] == args[1]

        f = Lambda(_cb, "kaka")
        f("kaka")
        try:
            f("foo")
            assert False
        except AssertionError:
            pass


class TestImage(TestCase):

    ext_to_mime = dict(jpg='image/jpeg', gif='image/gif', ico='image/x-icon', png='image/png', svg='image/svg+xml')

    def setUp(self):
        self.imagedir = resource_filename('images', 'test/data')
        self.files = [fn for fn in find_matching_files(self.imagedir, ['png', 'gif', 'jpeg', 'jpg', 'ico', 'svg'])]

    def test_match(self):
        assert any('sunet256.png' in fn for fn in self.files)

    def test_convert(self):
        for fn in self.files:
            (basename, _, ext) = fn.rpartition('.')
            mime_type = TestImage.ext_to_mime.get(ext, None)
            assert mime_type is not None
            url = f"file://{fn}"
            assert url
            r = url_get(url)
            assert r
            assert r.content
            img = img_to_data(r.content, mime_type)
            assert img
            print(img)


class TestResource(TestCase):
    def test_cmp(self):
        r1 = Resource("https://mds.edugain.org", ResourceOpts(via=[lambda x: x]))
        r2 = Resource("https://mds.edugain.org", ResourceOpts())

        assert r1 == r2


class TestConfig(TestCase):
    def test_as_list_of_string(self):
        x = as_list_of_string('a,b')
        print(x)
        assert len(x) == 2
        assert x[0] == 'a'
        assert x[1] == 'b'


class TestEntitiesDescriptor(TestCase):
    """Aggregates built for one request must not move the shared store entities."""

    MD = NS['md']

    def _entities(self):
        from pyuppsala import etree

        return [
            etree.fromstring(
                f'<md:EntityDescriptor xmlns:md="{self.MD}" entityID="https://e{i}.example.org/sp">'
                f'<md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/>'
                f'</md:EntityDescriptor>'
            )
            for i in range(3)
        ]

    def test_entitiesdescriptor_copies_shared_entities(self):
        """A second aggregate from the same entities leaves the first one intact.

        pyuppsala's cross-document append has lxml's move semantics for Python
        proxies: without a copy, request 2 would re-point and detach the entities
        that request 1 just aggregated, emptying request 1's document and racing
        between pyffd worker threads (PyBorrowMutError from repoint_subtree).
        """
        from pyff.samlmd import entitiesdescriptor

        store = self._entities()
        first = entitiesdescriptor(store, 'https://md.example.org/first', lookup_fn=None, validate=False)
        second = entitiesdescriptor(store, 'https://md.example.org/second', lookup_fn=None, validate=False)

        self.assertEqual(3, len(first))
        self.assertEqual(3, len(second))
        for entity in store:
            self.assertIsNone(entity.getparent(), "store entity was moved into a request aggregate")
            self.assertIs(root(entity), entity)
        self.assertEqual(
            [e.get('entityID') for e in store],
            [e.get('entityID') for e in first],
        )

    def test_entitiesdescriptor_does_not_declare_xml_prefix(self):
        """The aggregate root must not carry an explicit xmlns:xml declaration.

        .NET's SignedXml keeps it in the exclusive c14n output, so a signature
        over such a root fails to verify in ADFSToolkit although libxml2 based
        verifiers accept it.
        """
        from pyuppsala import etree

        from pyff.samlmd import entitiesdescriptor

        entities = [
            etree.fromstring(
                f'<md:EntityDescriptor xmlns:md="{self.MD}" xmlns:ds="{NS["ds"]}"'
                f' entityID="https://e{i}.example.org/sp">'
                f'<md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
                f'<md:KeyDescriptor><ds:KeyInfo/></md:KeyDescriptor>'
                f'</md:SPSSODescriptor>'
                f'<md:Organization><md:OrganizationName xml:lang="en">Org {i}</md:OrganizationName></md:Organization>'
                f'</md:EntityDescriptor>'
            )
            for i in range(3)
        ]

        t = entitiesdescriptor(entities, 'https://md.example.org/first', lookup_fn=None, validate=False)

        self.assertNotIn('xml', t.nsmap)
        serialized = etree.tostring(t, encoding='unicode')
        self.assertNotIn('xmlns:xml=', serialized)
        # Used pyff prefixes are consolidated onto the root; unused ones are pruned.
        self.assertEqual(NS['md'], t.nsmap.get('md'))
        self.assertEqual(NS['ds'], t.nsmap.get('ds'))

    XS = 'http://www.w3.org/2001/XMLSchema'
    XSI = 'http://www.w3.org/2001/XMLSchema-instance'

    def _xsd_entities(self, declare_xsd):
        """Entities whose only use of the 'xsd' prefix is inside an xsi:type value."""
        from pyuppsala import etree

        xsd_decl = f' xmlns:xsd="{self.XS}"' if declare_xsd else ''
        return [
            etree.fromstring(
                f'<md:EntityDescriptor xmlns:md="{self.MD}" xmlns:xsi="{self.XSI}"{xsd_decl} '
                f'entityID="https://e{i}.example.org/sp">'
                f'<md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/>'
                f'<md:Extensions xsi:type="xsd:string"/>'
                f'</md:EntityDescriptor>'
            )
            for i in range(3)
        ]

    def _assert_xsd_survives(self, aggregate):
        """The XMLSchema namespace stays bound to 'xsd' in the aggregate and after a round trip.

        Regression for https://bugs.launchpad.net/lxml/+bug/2119535, where the xmlns:xsd
        declaration was lost when elements were appended to a new tree, leaving a dangling
        xsi:type="xsd:string" that fails schema validation.
        """
        from pyuppsala import etree

        entities = aggregate.findall('{%s}EntityDescriptor' % self.MD)
        self.assertEqual(3, len(entities))
        for entity in entities:
            self.assertEqual(self.XS, entity.nsmap.get('xsd'))

        reparsed = etree.fromstring(etree.tostring(aggregate, encoding='unicode'))
        for entity in reparsed.findall('{%s}EntityDescriptor' % self.MD):
            self.assertEqual(self.XS, entity.nsmap.get('xsd'))
            ext = entity.find('{%s}Extensions' % self.MD)
            self.assertEqual('xsd:string', ext.get('{%s}type' % self.XSI))

    def test_entitiesdescriptor_keeps_xsd_declared_on_entities(self):
        """xmlns:xsd declared on the entities survives aggregation, with and without copying."""
        from pyff.samlmd import entitiesdescriptor

        for copy_entities in (True, False):
            with self.subTest(copy=copy_entities):
                t = entitiesdescriptor(
                    self._xsd_entities(declare_xsd=True),
                    'https://md.example.org/first',
                    lookup_fn=None,
                    validate=False,
                    copy=copy_entities,
                )
                self._assert_xsd_survives(t)

    def test_entitiesdescriptor_keeps_xsd_declared_via_nsmap(self):
        """xmlns:xsd passed through the nsmap argument (the reporter's setup) survives aggregation."""
        from pyff.samlmd import entitiesdescriptor

        for copy_entities in (True, False):
            with self.subTest(copy=copy_entities):
                t = entitiesdescriptor(
                    self._xsd_entities(declare_xsd=False),
                    'https://md.example.org/first',
                    lookup_fn=None,
                    validate=False,
                    copy=copy_entities,
                    nsmap={'xsd': self.XS},
                )
                self._assert_xsd_survives(t)

    def test_entitiesdescriptor_copy_false_moves(self):
        """copy=False keeps the historical (lxml) move behaviour for callers that want it."""
        from pyff.samlmd import entitiesdescriptor

        store = self._entities()
        first = entitiesdescriptor(store, 'https://md.example.org/first', lookup_fn=None, validate=False, copy=False)
        self.assertEqual(3, len(first))
        for entity in store:
            self.assertIs(entity.getparent(), first)

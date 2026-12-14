import gc
import json
import os
import shutil
import tempfile
import unittest
import weakref
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest import mock
from urllib.parse import quote as urlescape

import pytest
import requests
from mako.lookup import TemplateLookup
from pyramid import httpexceptions as exc
from pyramid.testing import DummyRequest
from pyuppsala import etree
from wsgi_intercept.interceptor import RequestsInterceptor, UrllibInterceptor

from pyff.api import SEARCH_DEPRECATED_SINCE, _log_search_deprecation, mkapp, search_handler
from pyff.constants import THISS_MDQ_URL, config
from pyff.resource import ResourceException
from pyff.samlmd import iter_entities
from pyff.test import SignerTestCase
from pyff.test.test_pipeline import PipeLineTest


class PyFFAPITest(PipeLineTest):
    """
    Runs twill tests using the wsgi-intercept
    """

    mdx = None
    mdx_template = None
    app = None
    tmp = None

    @classmethod
    def setUpClass(cls):
        SignerTestCase.setUpClass()
        cls.templates = TemplateLookup(directories=[os.path.join(cls.datadir, 'mdx')])
        with tempfile.TemporaryDirectory() as td:
            cls.tmp = td
            cls.mdx = os.path.join(td, 'mdx.fd')
            cls.mdx_template = cls.templates.get_template('mdx.fd')
            with open(cls.mdx, "w+") as fd:
                fd.write(cls.mdx_template.render(ctx=cls))
            with open(cls.mdx) as r:
                print("".join(r.readlines()))
            config.local_copy_dir = td
            cls._app = mkapp(cls.mdx)
            cls.app = lambda *args, **kwargs: cls._app

    @classmethod
    def tearDownClass(cls):
        SignerTestCase.tearDownClass()
        if os.path.exists(cls.tmp):
            shutil.rmtree(cls.tmp)

    def test_status(self):
        with RequestsInterceptor(self.app, host='127.0.0.1', port=80) as url:
            r = requests.get(f"{url}/api/status")
            assert "application/json" in r.headers['content-type']
            assert "version" in r.text
            assert r.status_code == 200
            data = r.json()
            assert 'version' in data
            assert 'store' in data
            assert 'size' in data['store']
            assert int(data['store']['size']) >= 0

    def test_parse_robots(self):
        try:
            from urllib import robotparser
        except ImportError:
            raise unittest.SkipTest()

        rp = robotparser.RobotFileParser()
        with UrllibInterceptor(self.app, host='127.0.0.1', port=80) as url:
            rp.set_url(f"{url}/robots.txt")
            rp.read()
            assert not rp.can_fetch("*", url)

    def test_webfinger(self):
        with RequestsInterceptor(self.app, host='127.0.0.1', port=80) as url:
            r = requests.get(f"{url}/.well-known/webfinger?resource={url}")
            assert r.status_code == 200
            assert "application/json" in r.headers['content-type']
            data = r.json()
            assert data is not None
            assert 'expires' in data
            assert 'links' in data
            assert 'subject' in data
            assert data['subject'] == url
            for link in data['links']:
                assert 'rel' in link
                assert 'href' in link

    def test_webfinger_rel_dj(self):
        with RequestsInterceptor(self.app, host='127.0.0.1', port=80) as url:
            r = requests.get(f"{url}/.well-known/webfinger?resource={url}&rel=disco-json")
            assert r.status_code == 200
            assert "application/json" in r.headers['content-type']
            data = r.json()
            assert data is not None
            assert 'expires' in data
            assert 'links' in data
            assert 'subject' in data
            assert data['subject'] == url
            for link in data['links']:
                assert 'rel' in link
                assert link['rel'] in 'disco-json'
                assert link['rel'] not in 'urn:oasis:names:tc:SAML:2.0:metadata'
                assert 'href' in link

    @pytest.mark.skipif(os.environ.get('PYFF_SKIP_SLOW_TESTS') is not None, reason='Slow tests skipped')
    def test_load_and_query(self):
        with RequestsInterceptor(self.app, host='127.0.0.1', port=80) as url:
            r = requests.post(f"{url}/api/call/update")
            assert "application/samlmetadata+xml" in r.headers['Content-Type']

            # verify we managed to load something into the DB
            r = requests.get(f"{url}/api/status")
            assert "application/json" in r.headers['content-type']
            assert "version" in r.text
            assert r.status_code == 200
            data = r.json()
            assert 'version' in data
            assert 'store' in data
            assert 'size' in data['store']
            assert int(data['store']['size']) > 0

            # load the NORDUnet IdP as xml
            r = requests.get(f"{url}/entities/%7Bsha1%7Dc50752ce1d12c2b37da13a1a396b8e3895d35dd9.xml")
            assert r.status_code == 200
            assert 'application/samlmetadata+xml' in r.headers['Content-Type']

            # load the NORDUnet IdP as json
            r = requests.get(f"{url}/entities/%7Bsha1%7Dc50752ce1d12c2b37da13a1a396b8e3895d35dd9.json")
            assert "application/json" in r.headers['Content-Type']
            assert r.status_code == 200
            data = r.json()
            assert data is not None and len(data) == 1
            info = data[0]
            assert isinstance(info, dict)
            assert info['title'] == 'NORDUnet'
            assert 'nordu.net' in info['scope']

            # check that we get a discovery_responses where we expect one
            r = requests.get(f"{url}/entities/%7Bsha1%7Dc3ba81cede254454b64ee9743df19201fe34adc9.json")
            assert r.status_code == 200
            data = r.json()
            info = data[0]
            assert (
                'https://box-idp.nordu.net/simplesaml/module.php/saml/sp/discoResponse' in info['discovery_responses']
            )


class SearchHandlerTest(unittest.TestCase):
    """
    The search endpoint streams its result, and WSGI servers such as gunicorn
    only accept bytes from the response iterator.
    """

    class _Store:
        def __init__(self, results):
            self.results = results

        def search(self, query=None, entity_filter=None, **kwargs):
            return iter(self.results)

    def _search(self, results, **params):
        request = DummyRequest(params=params)
        request.registry = SimpleNamespace(md=SimpleNamespace(store=self._Store(results)))
        response = search_handler(request)
        return response, list(response.app_iter)

    def test_chunks_are_bytes(self):
        results = [
            {'entityID': 'https://idp1.example.org/idp', 'title': 'Example University'},
            {'entityID': 'https://idp2.example.org/idp', 'title': 'Östergötland'},
        ]
        _response, chunks = self._search(results, q='example')
        assert chunks
        assert all(isinstance(chunk, bytes) for chunk in chunks)
        assert json.loads(b''.join(chunks)) == results

    def test_single_result(self):
        results = [{'entityID': 'https://idp.example.org/idp', 'title': 'Example University'}]
        _response, chunks = self._search(results, q='example')
        assert all(isinstance(chunk, bytes) for chunk in chunks)
        assert json.loads(b''.join(chunks)) == results

    def test_no_results(self):
        _response, chunks = self._search([], q='nothing')
        assert all(isinstance(chunk, bytes) for chunk in chunks)
        assert b''.join(chunks) == b'[]'

    def test_content_type(self):
        response, _chunks = self._search([], q='example')
        assert response.content_type == 'application/json'

    def test_deprecation_headers(self):
        response, _chunks = self._search([], q='example')
        assert response.headers['Deprecation'] == f'@{SEARCH_DEPRECATED_SINCE}'
        assert response.headers['Link'] == f'<{THISS_MDQ_URL}>; rel="successor-version"'

    def test_deprecation_logged_once(self):
        _log_search_deprecation.cache_clear()
        with self.assertLogs('pyff.api', level='WARNING') as logs:
            self._search([], q='one')
            self._search([], q='two')
        assert len(logs.records) == 1
        assert 'deprecated' in logs.records[0].getMessage()
        assert THISS_MDQ_URL in logs.records[0].getMessage()


class PyFFAPITestResources(PipeLineTest):
    """
    Runs twill tests using the wsgi-intercept
    """

    mdx = None
    mdx_template = None
    app = None

    @classmethod
    def setUpClass(cls):
        SignerTestCase.setUpClass()
        config.local_copy_dir = tempfile.mkdtemp()
        cls.templates = TemplateLookup(directories=[os.path.join(cls.datadir, 'mdx')])
        cls.mdx = tempfile.NamedTemporaryFile('w').name
        # cls.mdx_template = cls.templates.get_template('mdx.fd')
        cls.test01 = os.path.join(cls.datadir, 'metadata', 'test01.xml')
        with open(cls.mdx, "w") as fd:
            fd.write(
                f"""
- when update:
    - load:
        - {cls.test01}
"""
            )
        with open(cls.mdx) as r:
            print("".join(r.readlines()))
        cls._app = mkapp(cls.mdx)
        cls.app = lambda *args, **kwargs: cls._app

    @classmethod
    def tearDownClass(cls):
        SignerTestCase.tearDownClass()
        if os.path.exists(cls.mdx):
            os.unlink(cls.mdx)
        if os.path.exists(config.local_copy_dir):
            shutil.rmtree(config.local_copy_dir)

    def test_api_resources(self):
        """"""
        with RequestsInterceptor(self.app, host='127.0.0.1', port=80) as url:
            r1 = requests.post(f'{url}/api/call/update')
            assert r1.status_code == 200

            r2 = requests.get(f'{url}/api/resources')
            assert 'application/json' in r2.headers['content-type']
            # assert "version" in r.text
            assert r2.status_code == 200
            data = r2.json()

            expected = [
                {
                    'Resource': f'file://{self.test01}',
                    'HTTP Response Headers': {'Content-Length': 3633},
                    'Status Code': '200',
                    'Reason': None,
                    'State': 'Ready',
                    'Entities': ['https://idp.example.com/saml2/idp/metadata.php'],
                    'Validation Errors': {},
                    'Expiration Time': data[0]['Expiration Time'],  # '2021-04-14 15:21:33.150742',
                    'Expired': False,
                    'Valid': True,
                    'Parser': 'SAML',
                    'Last Seen': data[0]['Last Seen'],  # '2021-04-14 14:21:33.150781',
                }
            ]
            assert data == expected

            # Now check the timestamps
            now = datetime.now(tz=timezone.utc)

            exp = datetime.fromisoformat(data[0]['Expiration Time'])
            assert (exp - now).total_seconds() > 3590
            assert (exp - now).total_seconds() < 3610

            last_seen = datetime.fromisoformat(data[0]['Last Seen'])
            assert (last_seen - now).total_seconds() < 60

            assert os.path.exists(os.path.join(config.local_copy_dir, urlescape(f'file://{self.test01}')))


class PyFFAPITestTrailingSlash(PipeLineTest):
    """
    A trailing slash is part of an entityID, except when there is no entityID at all -
    a bare /entities/ selects everything, just like /entities does.
    """

    mdx = None
    app = None
    idp = 'https://idp.example.com/saml2/idp/metadata.php'
    sp = 'https://sp.example.com/saml2/metadata/'

    @classmethod
    def setUpClass(cls):
        SignerTestCase.setUpClass()
        config.local_copy_dir = tempfile.mkdtemp()
        cls.test01 = os.path.join(cls.datadir, 'metadata', 'test01.xml')
        cls.test04 = os.path.join(cls.datadir, 'metadata', 'test04-trailing-slash-sp.xml')
        cls.mdx = tempfile.NamedTemporaryFile('w').name
        with open(cls.mdx, "w") as fd:
            fd.write(
                f"""
- when update:
    - load:
        - {cls.test01}
        - {cls.test04}
- when request:
    - select
    - pipe:
        - when accept application/xml:
            - finalize:
                cacheDuration: PT5H
                validUntil: P10D
            - emit application/xml
            - break
"""
            )
        cls._app = mkapp(cls.mdx)
        cls.app = lambda *args, **kwargs: cls._app

    @classmethod
    def tearDownClass(cls):
        SignerTestCase.tearDownClass()
        if os.path.exists(cls.mdx):
            os.unlink(cls.mdx)
        if os.path.exists(config.local_copy_dir):
            shutil.rmtree(config.local_copy_dir)

    def _entity_ids(self, url, path):
        """Return the set of entityIDs the API serves for path"""
        r = requests.get(f'{url}{path}', headers={'Accept': 'application/xml'})
        assert r.status_code == 200, f'{path} -> {r.status_code}'
        t = etree.fromstring(r.content)
        return {e.get('entityID') for e in iter_entities(t)}

    def test_entities_without_trailing_slash(self):
        with RequestsInterceptor(self.app, host='127.0.0.1', port=80) as url:
            assert requests.post(f'{url}/api/call/update').status_code == 200
            assert self._entity_ids(url, '/entities') == {self.idp, self.sp}

    def test_entities_with_trailing_slash(self):
        with RequestsInterceptor(self.app, host='127.0.0.1', port=80) as url:
            assert requests.post(f'{url}/api/call/update').status_code == 200
            assert self._entity_ids(url, '/entities/') == {self.idp, self.sp}

    def test_entity_id_keeps_its_trailing_slash(self):
        """An entityID ending in a slash must not be truncated - cf. issue #298"""
        with RequestsInterceptor(self.app, host='127.0.0.1', port=80) as url:
            assert requests.post(f'{url}/api/call/update').status_code == 200
            # the unescaped form - WSGI hands us a single slash after the scheme
            assert self._entity_ids(url, '/entities/https:/sp.example.com/saml2/metadata/') == {self.sp}
            # ... and the escaped form
            assert self._entity_ids(url, f'/entities/{urlescape(self.sp, safe="")}') == {self.sp}

    def test_entity_id_without_trailing_slash_is_not_found(self):
        """Dropping the slash from an entityID that has one must not match it"""
        with RequestsInterceptor(self.app, host='127.0.0.1', port=80) as url:
            assert requests.post(f'{url}/api/call/update').status_code == 200
            assert self._entity_ids(url, '/entities/https:/sp.example.com/saml2/metadata') == set()


class _PipelineResult(list):
    """A pipeline result that can be weakly referenced, to observe when it is freed"""


class PyFFAPITestErrorResponses(PipeLineTest):
    """
    Errors while processing a request must have the right status, and must not keep the pipeline result - often
    the whole selected metadata tree - alive after the request: cf. issue #283.
    """

    mdx = None
    app = None

    @classmethod
    def setUpClass(cls):
        SignerTestCase.setUpClass()
        config.local_copy_dir = tempfile.mkdtemp()
        cls.mdx = tempfile.NamedTemporaryFile('w').name
        with open(cls.mdx, "w") as fd:
            fd.write(
                f"""
- when update:
    - load:
        - {os.path.join(cls.datadir, 'metadata', 'test01.xml')}
- when request:
    - select
    - pipe:
        - when accept application/xml:
            - emit application/xml
            - break
"""
            )
        cls._app = mkapp(cls.mdx)
        cls.app = lambda *args, **kwargs: cls._app

    @classmethod
    def tearDownClass(cls):
        SignerTestCase.tearDownClass()
        if os.path.exists(cls.mdx):
            os.unlink(cls.mdx)
        if os.path.exists(config.local_copy_dir):
            shutil.rmtree(config.local_copy_dir)

    def _request_with_pipeline_result(self, url, fail=False, error=None):
        """
        GET /entities as text/plain with the pipeline replaced by one producing a weakly referenceable result,
        then failing if ``fail`` (with a RuntimeError) or with the ``error`` factory's exception, raised while a
        KeyError is being handled. The garbage collector is off, so only reference counting can free the result.

        :return: the HTTP status and whether the result was freed once the request was done
        """
        refs = []

        def process(*args, **kwargs):
            result = _PipelineResult(['<md:EntitiesDescriptor/>'])
            refs.append(weakref.ref(result))
            if error is not None:
                try:
                    raise KeyError("first failure")
                except KeyError:
                    raise error()
            if fail:
                raise RuntimeError("pipeline failed")
            return result

        gc.collect()
        gc.disable()
        try:
            with mock.patch.object(self._app.registry.plumbings[0], 'process', process):
                status = requests.get(f'{url}/entities', headers={'Accept': 'text/plain'}).status_code
            return status, refs[0]() is None
        finally:
            gc.enable()

    def test_unacceptable_type_is_406(self):
        """No pipeline branch and no format matches text/plain: that is 406 Not Acceptable, not a server error"""
        with RequestsInterceptor(self.app, host='127.0.0.1', port=80) as url:
            assert requests.post(f'{url}/api/call/update').status_code == 200
            r = requests.get(f'{url}/entities', headers={'Accept': 'text/plain'})
            assert r.status_code == 406

    def test_406_frees_the_pipeline_result(self):
        with RequestsInterceptor(self.app, host='127.0.0.1', port=80) as url:
            status, freed = self._request_with_pipeline_result(url, fail=False)
            assert status == 406
            assert freed, "the pipeline result outlived a 406 response"

    def test_500_frees_the_pipeline_result(self):
        with RequestsInterceptor(self.app, host='127.0.0.1', port=80) as url:
            status, freed = self._request_with_pipeline_result(url, fail=True)
            assert status == 500
            assert freed, "the pipeline result outlived a 500 response"

    def test_http_error_raised_while_handling_another_frees_the_pipeline_result(self):
        """An HTTP error chained to another exception must not keep the result alive through __context__"""
        with RequestsInterceptor(self.app, host='127.0.0.1', port=80) as url:
            status, freed = self._request_with_pipeline_result(url, error=exc.HTTPNotFound)
            assert status == 404
            assert freed, "the pipeline result outlived a chained 404 response"

    def test_409_frees_the_pipeline_result(self):
        with RequestsInterceptor(self.app, host='127.0.0.1', port=80) as url:
            status, freed = self._request_with_pipeline_result(url, error=lambda: ResourceException("conflict"))
            assert status == 409
            assert freed, "the pipeline result outlived a 409 response"

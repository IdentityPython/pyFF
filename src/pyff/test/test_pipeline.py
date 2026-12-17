import json
import os
import shutil
import tempfile
import threading
import time
import weakref
from concurrent.futures import ThreadPoolExecutor
from io import StringIO
from unittest.mock import MagicMock, patch

import pytest
import yaml
from mako.lookup import TemplateLookup

from pyff import builtins
from pyff.constants import NS
from pyff.exceptions import MetadataException
from pyff.parse import ParserException
from pyff.pipes import PipeException, Plumbing, plumbing
from pyff.repo import MDRepository
from pyff.resource import ResourceException
from pyff.samlmd import iter_entities
from pyff.test import ExitException, SignerTestCase
from pyff.utils import hash_id, parse_xml, resource_filename, root

__author__ = 'leifj'

# The 'builtins' import appears unused to static analysers, ensure it isn't removed
assert builtins is not None


class PipeLineTest(SignerTestCase):
    @pytest.fixture(autouse=True)
    def _capsys(self, capsys):
        self._capsys = capsys

    @property
    def captured_stdout(self) -> str:
        """Return anything written to STDOUT during this test"""
        out, _err = self._capsys.readouterr()  # type: ignore
        return out

    @property
    def captured_stderr(self) -> str:
        """Return anything written to STDERR during this test"""
        _out, err = self._capsys.readouterr()  # type: ignore
        return err

    @pytest.fixture(autouse=True)
    def _caplog(self, caplog):
        """Return anything written to the logging system during this test"""
        self._caplog = caplog

    @property
    def captured_log_text(self) -> str:
        return self._caplog.text  # type: ignore

    def run_pipeline(self, pl_name, ctx=None, md=None):
        if ctx is None:
            ctx = dict()

        if md is None:
            md = MDRepository()

        templates = TemplateLookup(directories=[os.path.join(self.datadir, 'simple-pipeline')])
        pipeline = tempfile.NamedTemporaryFile('w').name
        template = templates.get_template(pl_name)
        with open(pipeline, "w") as fd:
            fd.write(template.render(ctx=ctx))
        res = plumbing(pipeline).process(md, state={'batch': True, 'stats': {}})
        os.unlink(pipeline)
        return res, md, ctx

    def exec_pipeline(self, pstr):
        md = MDRepository()
        p = yaml.safe_load(StringIO(pstr))
        print(f"\n{yaml.dump(p)}")
        pl = Plumbing(p, pid="test")
        res = pl.process(md, state={'batch': True, 'stats': {}})
        return res, md

    @classmethod
    def setUpClass(cls):
        SignerTestCase.setUpClass()

    def setUp(self):
        SignerTestCase.setUpClass()
        self.templates = TemplateLookup(directories=[os.path.join(self.datadir, 'simple-pipeline')])


class ParseTest(PipeLineTest):
    def test_parse(self):
        res, md = self.exec_pipeline(
            f"""
- load:
    - {self.datadir}/metadata
- select
- stats
"""
        )
        eIDs = [e.get('entityID') for e in md.store]
        assert 'https://idp.example.com/saml2/idp/metadata.php1' not in eIDs
        assert 'https://idp.example.com/saml2/idp/metadata.php' in eIDs
        assert (
            "removing 'https://idp.example.com/saml2/idp/metadata.php1': schema validation failed"
            in self.captured_log_text
        )

    def test_select_match_ip_hint(self):
        md = MDRepository()
        p = yaml.safe_load(
            StringIO(
                f"""
- load:
    - {self.datadir}/metadata/test01.xml
- select
"""
            )
        )
        res = Plumbing(p, pid="test").process(md, state={'batch': True, 'stats': {}, 'match': '10.1.2.3'})
        assert [e.get('entityID') for e in iter_entities(res)] == ['https://idp.example.com/saml2/idp/metadata.php']


# To run all LoadErrorTests: ./setup.py test -s pyff.test.test_pipeline.LoadErrorTest
# To run individual test: ./setup.py test -s pyff.test.test_pipeline.LoadErrorTest.test_fail_on_error_no_file
class LoadErrorTest(PipeLineTest):
    # A File that does not exist must throw an error with fail_on_error=True
    def test_fail_on_error_no_file(self):
        try:
            res, _md = self.exec_pipeline(
                f"""
    - load fail_on_error True:
        - {self.datadir}/file_that_does_not_exist.xml
    - select
    - stats
    """
            )
        except ResourceException as ex:
            print("----\n", ex, "\n++++")
            assert "file_that_does_not_exist.xml" in str(ex)
            return True

        assert "Expected PipeException or ResourceException" == False

    # A File that does not exist must throw an error with fail_on_error=True
    def test_fail_on_error_no_file_url(self):
        try:
            res, _md = self.exec_pipeline(
                f"""
    - load fail_on_error True:
        - file://{self.datadir}/file_that_does_not_exist.xml
    - select
    - stats
    """
            )
        except ResourceException as ex:
            print(str(ex))
            assert "file_that_does_not_exist.xml" in str(ex)
            return True

        assert "Expected ResourceException" == False

    # An URL that cannot be downloaded must throw an error with fail_on_error=True
    # Note: Due to load_url retries it takes 20s to complete this test
    def test_fail_on_error_no_url(self):
        try:
            res, _md = self.exec_pipeline(
                """
    - load fail_on_error True:
        - http://127.0.0.1/does_not_exist.xml
    - select
    - stats
    """
            )
        except BaseException as ex:
            print(ex)
            assert "does_not_exist.xml" in str(ex)
            return True

        assert "Expected Exception" == False

    # A file with invalid XML must throw an exception with fail_on_error True:
    def test_fail_on_error_invalid_file(self):
        try:
            res, _md = self.exec_pipeline(
                f"""
    - load fail_on_error True:
        - {self.datadir}/metadata/test01.xml
        - {self.datadir}/metadata/test02-invalid.xml
    - select
    - stats
"""
            )
        except (MetadataException, ParserException, ResourceException) as ex:
            print(ex)
            return True

        assert "Expected MetadataException or ParserException" == False

    # A directory with a file with invalid metadata must throw an exception with fail_on_error True and filter_invalid False:
    def test_fail_on_error_invalid_dir(self):
        try:
            res, _md = self.exec_pipeline(
                f"""
    - load fail_on_error True filter_invalid False:
        - {self.datadir}/metadata/
    - select
    - stats
    """
            )
        except (MetadataException, ParserException, ResourceException) as ex:
            print(ex)
            return True

        assert "Expected MetadataException or ParserException" == False

    # A file with invalid XML must not throw an exception by default (fail_on_error False):
    def test_no_fail_on_error_invalid_file(self):
        _res, md = self.exec_pipeline(
            f"""
    - load:
        - {self.datadir}/metadata/test01.xml
        - {self.datadir}/metadata/test02-invalid.xml
    - select
    - stats
    """
        )
        # Test that the test01.xml was loaded
        assert md.lookup('https://idp.example.com/saml2/idp/metadata.php')

    # Loading an xml file with an invalid entity must throw when filter_invalid False and fail_on_error True
    def test_fail_on_error_invalid_entity(self):
        try:
            res, _md = self.exec_pipeline(
                f"""
    - load fail_on_error True filter_invalid False:
        - {self.datadir}/metadata/test01.xml
        - {self.datadir}/metadata/test03-invalid.xml
    - select
    - stats
    """
            )
        except (MetadataException, ParserException) as ex:
            print(ex)
            # pyuppsala reports schema-validation failures as pyFF's
            # "Validation error while parsing ..." MetadataException (lxml's
            # libxml2-specific ":SCHEMASV:" error code no longer applies).
            assert "Validation error" in str(ex)
            assert "/metadata/test03-invalid.xml" in str(ex)
            return True

        assert "Expected MetadataException or ParserException" == False

    # Test default behaviour. Loading a file with an invalid entity must not raise an exception
    def test_no_fail_on_error_invalid_entity(self):
        _res, md = self.exec_pipeline(
            f"""
    - load:
        - {self.datadir}/metadata/test01.xml
        - {self.datadir}/metadata/test03-invalid.xml
    - select
    - stats
    """
        )
        # Test that the test01.xml was loaded
        assert md.lookup('https://idp.example.com/saml2/idp/metadata.php')

    # A directory with a file with invalid metadata must not throw by default:
    def test_no_fail_on_error_invalid_dir(self):
        _res, md = self.exec_pipeline(
            f"""
    - load:
        - {self.datadir}/metadata/
    - select
    - stats
    """
        )
        # Test that the test01.xml was loaded
        assert md.lookup('https://idp.example.com/saml2/idp/metadata.php')


class LoadFileNameTest(PipeLineTest):
    """
    A metadata file loads whatever characters its name contains, also when it is listed directly rather than found
    in a directory: cf. issue #291.
    """

    NAMES = [
        'plain.xml',
        'a#b.xml',
        'a?b.xml',
        'a%20b.xml',
        'https%3A%2F%2Fidp.example.com%2Fidp.xml',
        'åäö.xml',
        'Räksmörgås#1.xml',
    ]

    def setUp(self):
        super().setUp()
        self.tmpdir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmpdir)

    def test_file_name_with_url_special_characters(self):
        for name in self.NAMES:
            with self.subTest(name=name):
                path = os.path.join(self.tmpdir, name)
                shutil.copy(os.path.join(self.datadir, 'metadata', 'test01.xml'), path)
                _res, md = self.exec_pipeline(f"- load:\n    - {path}\n")
                assert md.lookup('https://idp.example.com/saml2/idp/metadata.php'), f"{name} was not loaded"
                os.unlink(path)


class XRDTest(PipeLineTest):
    """
    Each XRD Link's certificates are the trusted signers of the metadata it points to: cf. issue #264.
    """

    def setUp(self):
        super().setUp()
        self.tmpdir = tempfile.mkdtemp()
        self.signed = os.path.join(self.tmpdir, 'signed.xml')
        self.exec_pipeline(
            f"""
- load:
    - {self.datadir}/simple-pipeline
- select
- finalize:
    cacheDuration: PT5H
    validUntil: P10D
- sign:
    key: {self.private_keyspec}
    cert: {self.public_keyspec}
- publish:
    output: {self.signed}
"""
        )
        with open(self.public_keyspec) as fd:
            self.signer_cert = fd.read()

    def tearDown(self):
        shutil.rmtree(self.tmpdir)

    @staticmethod
    def _other_cert():
        """A self-signed certificate for a key that did not sign the metadata"""
        import datetime

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'other')])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=2))
            .sign(key, hashes.SHA256())
        )
        return cert.public_bytes(serialization.Encoding.PEM).decode()

    def _load_via_xrd(self, href, certs):
        """Load ``href`` through an XRD Link carrying ``certs`` (PEM) and return the loaded entityIDs"""
        key_infos = "".join(
            '<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>'
            + "".join(pem.strip().splitlines()[1:-1])
            + '</ds:X509Certificate></ds:X509Data></ds:KeyInfo>'
            for pem in certs
        )
        xrd = os.path.join(self.tmpdir, 'links.xrd')
        with open(xrd, 'w') as fd:
            fd.write(
                f'<XRDS xmlns="{NS["xrd"]}"><XRD><Subject>{href}</Subject>'
                f'<Link rel="{NS["md"]}" href="{href}"><Title>test</Title>{key_infos}</Link></XRD></XRDS>'
            )
        _res, md = self.exec_pipeline(f"- load:\n    - {xrd}\n")
        return {e.get('entityID') for e in md.store}

    def _signed_url(self):
        return f'file://{self.signed}'

    def _tampered_url(self):
        """The signed metadata with one entityID changed after signing"""
        tampered = os.path.join(self.tmpdir, 'tampered.xml')
        with open(self.signed) as src, open(tampered, 'w') as dst:
            dst.write(src.read().replace('https://idp.aco.net/idp/shibboleth', 'https://evil.example.org/idp'))
        return f'file://{tampered}'

    def test_link_certificate_verifies(self):
        assert 'https://idp.aco.net/idp/shibboleth' in self._load_via_xrd(self._signed_url(), [self.signer_cert])

    def test_wrong_link_certificate_is_rejected(self):
        assert self._load_via_xrd(self._signed_url(), [self._other_cert()]) == set()

    def test_tampered_metadata_is_rejected(self):
        assert self._load_via_xrd(self._tampered_url(), [self.signer_cert]) == set()

    def test_any_link_certificate_verifies(self):
        """A key rollover lists both the old and the new certificate"""
        entity_ids = self._load_via_xrd(self._signed_url(), [self._other_cert(), self.signer_cert])
        assert 'https://idp.aco.net/idp/shibboleth' in entity_ids

    def test_link_without_certificate_is_loaded_unverified(self):
        """As in pyFF 2.0.0: without a certificate there is nothing to verify against"""
        assert 'https://evil.example.org/idp' in self._load_via_xrd(self._tampered_url(), [])


class SortTest(PipeLineTest):
    EID1 = "https://idp.aco.net/idp/shibboleth"
    EID2 = "https://idp.example.com/saml2/idp/metadata.php"
    EID3 = "https://sharav.abes.fr/idp/shibboleth"

    @staticmethod
    def _run_sort_test(expected_order, sxp, res, output):
        if sxp is not None:
            # Verify expected warnings for missing sort values
            for e in expected_order:
                try:
                    if not isinstance(e[1], bool):
                        raise TypeError
                    if not e[1]:
                        keygen_fail_str = (
                            f"Sort pipe: unable to sort entity by '{sxp}'. Entity '{e[0]}' has no such value"
                        )
                        try:
                            assert keygen_fail_str in str(output)
                        except AssertionError:
                            print(
                                f"Test failed on expecting missing sort value from: '{e[0]}'.\n"
                                f"Could not find string on the output: '{keygen_fail_str}'.\nOutput was:\n {output}"
                            )
                            raise
                except (IndexError, TypeError):
                    print(
                        f"Test failed for: '{''.join(str(e))}' due to 'order_by' xpath "
                        "supplied without proper expectation tuple."
                    )
                    raise

        # Verify order
        from pyff.samlmd import iter_entities

        elts = list(iter_entities(res))
        print(f"elts: {elts}")
        for i, me in enumerate(expected_order):
            print(f"{i}: {me}")
            try:
                assert elts[i].attrib.get("entityID") == me[0]
            except AssertionError:
                print(
                    f"Test failed on verifying sort position {i:d}.\nExpected: {me[0]}; "
                    f"Found: {elts[i].attrib.get('entityID')} "
                )
                raise

    # Test sort by entityID only
    def test_sort(self):
        sxp = None
        res, _md = self.exec_pipeline(
            f"""
    - load:
        - {self.datadir}/metadata/test01.xml
        - {self.datadir}/metadata/sharav.abes.fr.xml
        - {self.datadir}/simple-pipeline/idp.aco.net.xml
    - select:
        - "!//md:EntityDescriptor[md:IDPSSODescriptor]"
    - sort
    - dump
    - stats
    """
        )

        # tuple format (entityID, has value for 'order_by' xpath)
        expected_order = [(self.EID1,), (self.EID2,), (self.EID3,)]
        self._run_sort_test(expected_order, sxp, res, self.captured_log_text)

    # Test sort entries first by registrationAuthority
    def test_sort_by_ra(self):
        sxp = ".//md:Extensions/mdrpi:RegistrationInfo/@registrationAuthority"
        res, md = self.exec_pipeline(
            f"""
    - load:
        - {self.datadir}/metadata/test01.xml
        - {self.datadir}/metadata/sharav.abes.fr.xml
        - {self.datadir}/simple-pipeline/idp.aco.net.xml
    - select:
        - "!//md:EntityDescriptor[md:IDPSSODescriptor]"
    - sort order_by {sxp}
    - stats
    """
        )

        # tuple format (entityID, has value for 'order_by' xpath)
        expected_order = [(self.EID3, True), (self.EID1, False), (self.EID2, False)]
        self._run_sort_test(expected_order, sxp, res, self.captured_log_text)

    # Test group entries by specific NameIDFormat support
    def test_sort_group(self):
        sxp = ".//md:IDPSSODescriptor/md:NameIDFormat[./text()='urn:mace:shibboleth:1.0:nameIdentifier']"
        res, md = self.exec_pipeline(
            f"""
    - load:
        - {self.datadir}/metadata/test01.xml
        - {self.datadir}/metadata/sharav.abes.fr.xml
        - {self.datadir}/simple-pipeline/idp.aco.net.xml
    - select:
        - "!//md:EntityDescriptor[md:IDPSSODescriptor]"
    - sort order_by {sxp}
    - stats
    """
        )
        # tuple format (entityID, has value for 'order_by' xpath)
        expected_order = [(self.EID1, True), (self.EID3, True), (self.EID2, False)]
        self._run_sort_test(expected_order, sxp, res, self.captured_log_text)


class TestPkcs11SigningConfig:
    """Verify parsing and validation of PKCS#11 signing selectors."""

    @pytest.fixture(autouse=True)
    def _isolated_provider_cache(self):
        with (
            patch.object(builtins, '_pkcs11_provider_cache', {}),
            patch.object(builtins, '_pkcs11_signing_locks', {}),
        ):
            yield

    @pytest.mark.parametrize('failure_stage', ['signer', 'sign'])
    def test_signing_failure_releases_session_with_retained_traceback(self, failure_stage):
        """A retained error must not keep a token logged in on the next request."""
        sessions = []

        class Session:
            pass

        class Provider:
            slot_id = 7

            def open_session(self, _pin):
                assert all(reference() is None for reference in sessions)
                session = Session()
                sessions.append(weakref.ref(session))
                return session

        class Signer:
            def __init__(self, session, _label, _algorithm):
                self.session = session

        class Context:
            def __init__(self, _manager):
                pass

            def set_hsm_signer(self, signer):
                self.signer = signer

        errors = []
        # Native call argument errors model a PyO3 exception without adding a
        # Python mock traceback frame that independently retains its arguments.
        signer_type = object if failure_stage == 'signer' else Signer
        with (
            patch.object(builtins.pybergshamra, 'Pkcs11Signer', signer_type),
            patch.object(builtins.pybergshamra, 'DsigContext', Context),
        ):
            for _ in range(2):
                try:
                    builtins._sign_pkcs11(Provider(), '/module.so', 'pin', 'key', '<root/>')
                except TypeError as error:
                    errors.append(error)
                else:
                    pytest.fail('Expected a native argument error')
                assert all(reference() is None for reference in sessions)
        assert len(errors) == len(sessions) == 2

    def test_serializes_login_across_providers_for_same_token(self):
        """Aliases for one token cannot overlap authenticated signing lifetimes."""
        sessions = []
        start = threading.Barrier(2)

        class Session:
            pass

        class Provider:
            slot_id = 7

            def open_session(self, _pin):
                assert all(reference() is None for reference in sessions), 'token already logged in'
                session = Session()
                sessions.append(weakref.ref(session))
                time.sleep(0.05)
                return session

        class Signer:
            def __init__(self, session, _label, _algorithm, ec_curve=None):
                self.session = session

        class Context:
            def __init__(self, _manager):
                pass

            def set_hsm_signer(self, signer):
                self.signer = signer

        def sign(provider):
            start.wait(timeout=5)
            return builtins._sign_pkcs11(provider, '/module.so', 'pin', 'key', '<root/>')

        with (
            patch.object(builtins.pybergshamra, 'Pkcs11Signer', Signer),
            patch.object(builtins.pybergshamra, 'DsigContext', Context),
            patch.object(builtins.pybergshamra, 'sign_enveloped', lambda _ctx, xml, **_kwargs: xml),
            ThreadPoolExecutor(max_workers=2) as executor,
        ):
            results = list(executor.map(sign, [Provider(), Provider()]))
        assert results == ['<root/>', '<root/>']
        assert len(sessions) == 2
        assert all(reference() is None for reference in sessions)

    def test_parse_absolute_module_path(self):
        """Preserve an absolute module path and read the PIN environment selector."""
        module, label, pin, slot_id = builtins._parse_pkcs11_key_uri(
            "pkcs11:///usr/lib/libCryptoki2_64.so/sctest2?pin=env:LUNA_PIN"
        )

        assert module == "/usr/lib/libCryptoki2_64.so"
        assert label == "sctest2"
        assert pin == "env:LUNA_PIN"
        assert slot_id is None

    def test_parse_uri_slot_id(self):
        """Extract a numeric slot ID appended to the module path."""
        module, label, pin, slot_id = builtins._parse_pkcs11_key_uri(
            "pkcs11:///usr/lib/libCryptoki2_64.so:17/sctest2"
        )

        assert module == "/usr/lib/libCryptoki2_64.so"
        assert label == "sctest2"
        assert pin == "env:PYKCS11PIN"
        assert slot_id == 17

    def test_select_token_by_label_and_serial(self):
        """Select a token using its label and exact serial number."""
        provider_type = MagicMock()
        selected_provider = provider_type.with_token.return_value

        with patch.object(builtins.pybergshamra, 'Pkcs11Provider', provider_type):
            provider = builtins._select_pkcs11_provider(
                "/usr/lib/libCryptoki2_64.so",
                token_label="sc_ha",
                token_serial=11429933786539,
            )

        assert provider is selected_provider
        provider_type.with_token.assert_called_once_with(
            "/usr/lib/libCryptoki2_64.so",
            "sc_ha",
            token_serial="11429933786539",
        )

    def test_select_slot_id(self):
        """Select a token using an explicitly configured slot ID."""
        provider_type = MagicMock()
        selected_provider = provider_type.with_slot_id.return_value

        with patch.object(builtins.pybergshamra, 'Pkcs11Provider', provider_type):
            provider = builtins._select_pkcs11_provider(
                "/usr/lib/libCryptoki2_64.so",
                slot_id="17",
            )

        assert provider is selected_provider
        provider_type.with_slot_id.assert_called_once_with("/usr/lib/libCryptoki2_64.so", 17)

    def test_reuses_provider_for_equivalent_selector(self):
        """Keep the vendor module loaded across repeated signing requests."""
        provider_type = MagicMock()
        selected_provider = provider_type.with_token.return_value

        with patch.object(builtins.pybergshamra, 'Pkcs11Provider', provider_type):
            first = builtins._select_pkcs11_provider(
                "/usr/lib/libCryptoki2_64.so",
                token_label="sc_ha",
                token_serial=11429933786539,
            )
            second = builtins._select_pkcs11_provider(
                "/usr/lib/libCryptoki2_64.so",
                token_label="sc_ha",
                token_serial="11429933786539",
            )

        assert first is selected_provider
        assert second is selected_provider
        provider_type.with_token.assert_called_once_with(
            "/usr/lib/libCryptoki2_64.so",
            "sc_ha",
            token_serial="11429933786539",
        )

    def test_does_not_share_provider_between_selectors(self):
        """Keep distinct token selections in separate cache entries."""
        provider_type = MagicMock()

        with patch.object(builtins.pybergshamra, 'Pkcs11Provider', provider_type):
            builtins._select_pkcs11_provider(
                "/usr/lib/libCryptoki2_64.so",
                token_label="token-a",
            )
            builtins._select_pkcs11_provider(
                "/usr/lib/libCryptoki2_64.so",
                token_label="token-b",
            )

        assert provider_type.with_token.call_count == 2

    def test_constructs_provider_once_during_concurrent_first_access(self):
        """Serialize a cold cache so threaded requests cannot load twice."""
        provider_type = MagicMock()
        selected_provider = object()

        def create_provider(*_args, **_kwargs):
            time.sleep(0.05)
            return selected_provider

        provider_type.with_token.side_effect = create_provider

        def select_provider():
            return builtins._select_pkcs11_provider(
                "/usr/lib/libCryptoki2_64.so",
                token_label="sc_ha",
                token_serial="11429933786539",
            )

        with (
            patch.object(builtins.pybergshamra, 'Pkcs11Provider', provider_type),
            ThreadPoolExecutor(max_workers=2) as executor,
        ):
            providers = list(executor.map(lambda _item: select_provider(), range(2)))

        assert providers == [selected_provider, selected_provider]
        provider_type.with_token.assert_called_once()

    def test_pkcs11_signing_uses_owned_document(self):
        """Keep PKCS#11 signing away from the shared native document capsule."""
        from pyuppsala import etree

        xml = """\
<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">
  <md:EntityDescriptor entityID="https://sp.example.org/metadata"/>
</md:EntitiesDescriptor>
"""
        md = MDRepository()
        req = Plumbing.Request(
            Plumbing([], pid="pkcs11-owned-document"),
            md,
            t=etree.fromstring(xml),
            args={
                "key": "pkcs11:///usr/lib/libCryptoki2_64.so/sctest2",
                "token_label": "sc_ha",
            },
        )
        provider_type = MagicMock()

        with (
            patch.dict(os.environ, {"PYKCS11PIN": "secret"}),
            patch.object(builtins.pybergshamra, 'KeysManager', MagicMock()),
            patch.object(builtins.pybergshamra, 'DsigContext', MagicMock()),
            patch.object(builtins.pybergshamra, 'Pkcs11Provider', provider_type),
            patch.object(builtins.pybergshamra, 'Pkcs11Signer', MagicMock()),
            patch.object(builtins.pybergshamra, 'sign_enveloped', side_effect=lambda _ctx, value, **_kw: value) as sign,
            patch.object(builtins.pybergshamra, 'sign_enveloped_document') as sign_document,
        ):
            result = builtins.sign(req)

        sign.assert_called_once()
        sign_document.assert_not_called()
        assert result.find("{urn:oasis:names:tc:SAML:2.0:metadata}EntityDescriptor") is not None

    @pytest.mark.parametrize(
        "kwargs, message",
        [
            ({"token_serial": "serial"}, "token_serial requires token_label"),
            ({"slot_id": 17, "token_label": "sc_ha"}, "slot_id cannot be combined"),
            ({"uri_slot_id": 17, "slot_id": 18}, "Conflicting PKCS#11 slot IDs"),
            ({"slot_id": "not-a-number"}, "Invalid PKCS#11 slot ID"),
        ],
    )
    def test_reject_invalid_or_conflicting_selectors(self, kwargs, message):
        """Reject incomplete, malformed, or mutually exclusive selectors."""
        with pytest.raises(PipeException, match=message):
            builtins._select_pkcs11_provider("/usr/lib/libCryptoki2_64.so", **kwargs)


# noinspection PyUnresolvedReferences
class SigningTest(PipeLineTest):
    def test_signing(self):
        """Sign and publish an aggregate without losing its entities."""
        from pyuppsala import etree

        from pyff.constants import NS

        self.output = tempfile.NamedTemporaryFile('w').name
        res, md, _ctx = self.run_pipeline("signer.fd", self)
        eIDs = [e.get('entityID') for e in md.store]
        assert 'https://idp.aco.net/idp/shibboleth' in eIDs
        assert 'https://skriptenforum.net/shibboleth' in eIDs

        entity_tag = "{{{}}}EntityDescriptor".format(NS['md'])
        signed_tree = root(res)
        assert len(signed_tree.findall(entity_tag)) == 2

        with open(self.output, 'rb') as fd:
            published = etree.fromstring(fd.read())
        assert len(published.findall(entity_tag)) == 2
        os.unlink(self.output)

    def test_signing_single_entity(self):
        # Regression test for the MDQ single-entity path: after `first` the
        # working document is an EntityDescriptor that is still a child of the
        # selected EntitiesDescriptor. `sign` must sign *that* element (and
        # `publish`/`emit` must carry the signature), not the enclosing
        # aggregate root that later gets thrown away.
        from pyuppsala import etree

        from pyff.constants import NS
        from pyff.utils import check_signature

        self.output = tempfile.NamedTemporaryFile('w').name
        res, _md = self.exec_pipeline(
            f"""
- load:
    - {self.datadir}/simple-pipeline
- select:
    - https://idp.aco.net/idp/shibboleth
- first
- finalize:
    cacheDuration: PT5H
    validUntil: P10D
- sign:
    key: {self.private_keyspec}
    cert: {self.public_keyspec}
- publish:
    output: {self.output}
"""
        )
        entity_tag = "{{{}}}EntityDescriptor".format(NS['md'])
        signature_tag = "{{{}}}Signature".format(NS['ds'])

        t = root(res)
        assert t.tag == entity_tag
        assert t.get('entityID') == 'https://idp.aco.net/idp/shibboleth'
        assert len(t) > 0 and t[0].tag == signature_tag, "signature must be the entity's first child"
        assert t.get('ID') is not None
        check_signature(t, self.public_keyspec, only_one_signature=True)

        with open(self.output, 'rb') as fd:
            published = etree.fromstring(fd.read())
        assert published.tag == entity_tag
        assert published[0].tag == signature_tag, "published single entity must carry its signature"
        check_signature(published, self.public_keyspec, only_one_signature=True)
        os.unlink(self.output)

    def test_read_xml_and_sign(self):
        """Read an XML file as the working document and sign it without load/select."""
        from pyff.constants import NS
        from pyff.utils import check_signature

        tmpdir = tempfile.mkdtemp()
        try:
            src = os.path.join(tmpdir, 'mdsl.xml')
            with open(src, 'w') as fd:
                fd.write(
                    f'<ser:MetadataServiceList xmlns:ser="{NS["ser"]}" Version="1">'
                    '<ser:IssuerName>Test</ser:IssuerName></ser:MetadataServiceList>'
                )
            res, _md = self.exec_pipeline(
                f"""
- read_xml:
    file: {src}
- sign:
    key: {self.private_keyspec}
    cert: {self.public_keyspec}
"""
            )
        finally:
            shutil.rmtree(tmpdir)

        t = root(res)
        assert t.tag == "{{{}}}MetadataServiceList".format(NS['ser'])
        assert t.get('Version') == '1'
        assert t[0].tag == "{{{}}}Signature".format(NS['ds'])
        check_signature(t, self.public_keyspec, only_one_signature=True)

    def test_read_xml_rejects_bad_arguments(self):
        with pytest.raises(PipeException, match="usage: read_xml"):
            self.exec_pipeline("- read_xml:\n    other: value\n")
        with pytest.raises(OSError):
            self.exec_pipeline("- read_xml:\n    file: /nonexistent.xml\n")

    def test_verify_with_multiple_certificates_and_fingerprints(self):
        """A key rollover lists several signers; any one of them must verify."""
        import datetime
        import hashlib

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        from pyff.constants import NS
        from pyff.exceptions import MetadataException
        from pyff.utils import check_signature

        other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'other')])
        now = datetime.datetime.now(datetime.timezone.utc)
        other_cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(other_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=2))
            .sign(other_key, hashes.SHA256())
        )

        with open(self.public_keyspec, 'rb') as fd:
            signer_cert = x509.load_pem_x509_certificate(fd.read())

        def fingerprint(cert):
            return hashlib.sha1(cert.public_bytes(serialization.Encoding.DER)).hexdigest()

        tmpdir = tempfile.mkdtemp()
        try:
            src = os.path.join(tmpdir, 'mdsl.xml')
            other_pem = os.path.join(tmpdir, 'other.pem')
            with open(src, 'w') as fd:
                fd.write(
                    f'<ser:MetadataServiceList xmlns:ser="{NS["ser"]}" Version="1">'
                    '<ser:IssuerName>Test</ser:IssuerName></ser:MetadataServiceList>'
                )
            with open(other_pem, 'wb') as fd:
                fd.write(other_cert.public_bytes(serialization.Encoding.PEM))
            res, _md = self.exec_pipeline(
                f"""
- read_xml:
    file: {src}
- sign:
    key: {self.private_keyspec}
    cert: {self.public_keyspec}
"""
            )

            t = root(res)
            other_pem_text = other_cert.public_bytes(serialization.Encoding.PEM).decode()
            signer_pem_text = signer_cert.public_bytes(serialization.Encoding.PEM).decode()
            for keys in (
                [other_pem, self.public_keyspec],
                [self.public_keyspec, other_pem],
                [other_pem_text, signer_pem_text],
                [signer_pem_text, other_pem_text],
                [fingerprint(other_cert), fingerprint(signer_cert)],
                [fingerprint(signer_cert), fingerprint(other_cert)],
            ):
                check_signature(t, keys, only_one_signature=True)

            with pytest.raises(MetadataException):
                check_signature(t, other_pem)
            with pytest.raises(MetadataException):
                check_signature(t, [other_pem_text])
            with pytest.raises(MetadataException, match="does not match"):
                check_signature(t, fingerprint(other_cert))
            with pytest.raises(MetadataException, match="cannot be mixed"):
                check_signature(t, [other_pem, fingerprint(signer_cert)])
        finally:
            shutil.rmtree(tmpdir)

    def test_signing_and_validation(self):
        self.output = tempfile.NamedTemporaryFile('w').name
        _res_s, _md_s, _ctx_s = self.run_pipeline("signer.fd", self)
        _res_v, md_v, _ctx_v = self.run_pipeline("validator.fd", self)

        eIDs = [e.get('entityID') for e in md_v.store]
        assert 'https://idp.aco.net/idp/shibboleth' in eIDs
        assert 'https://skriptenforum.net/shibboleth' in eIDs
        os.unlink(self.output)

    def test_cert_report(self):
        self.output = tempfile.NamedTemporaryFile('w').name
        _res, md, _ctx = self.run_pipeline("certreport.fd", self)
        eIDs = [e.get('entityID') for e in md.store]
        assert 'https://idp.aco.net/idp/shibboleth' in eIDs
        assert 'https://skriptenforum.net/shibboleth' in eIDs
        with open(self.output) as fd:
            lines = fd.readline()
            assert len(lines) > 0

    def test_cert_report_swamid(self):
        self.output = tempfile.NamedTemporaryFile('w').name
        _res, md, _ctx = self.run_pipeline("certreport-swamid.fd", self)
        with open(self.output) as fd:
            print(fd.read())

    def test_info_and_dump(self):
        try:
            self.exec_pipeline(
                """
- load:
  - http://mds.swamid.se/md/swamid-2.0.xml
- select
- dump
- info
"""
            )
            assert 'https://idp.nordu.net/idp/shibboleth' in self.captured_stdout
        except OSError:
            pass

    def test_end_exit(self):
        with patch.multiple("sys", exit=self.sys_exit):
            try:
                self.exec_pipeline(
                    """
- end:
    code: 22
    message: "slartibartifast"
"""
                )
                assert False
            except OSError:
                pass
            except ExitException as ex:
                assert ex.code == 22
                assert "slartibartifast" in self.captured_stdout

    def test_single_dump(self):
        try:
            self.exec_pipeline(
                """
- dump
"""
            )
            assert '<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"/>' in self.captured_stdout
        except OSError:
            pass

    def test_missing_select(self):
        for stmt in (
            'publish',
            'signcerts',
            'info',
            'sign',
            'store',
            'finalize',
            'xslt',
            'certreport',
            'emit',
            'finalize',
            'first',
            'setattr',
            'stats',
        ):
            try:
                self.exec_pipeline(
                    f"""
- {stmt}
"""
                )
                assert False
            except PipeException:
                pass
            except OSError:
                pass

    def test_first_select_as(self):
        tmpfile = tempfile.NamedTemporaryFile('w').name
        try:
            self.exec_pipeline(
                f"""
- load:
   - file://{self.datadir}/metadata/test01.xml
- select as FOO:
- first
- publish: {tmpfile}
"""
            )
            t1 = parse_xml(resource_filename("metadata/test01.xml", self.datadir))
            assert t1 is not None
            entity_id = 'https://idp.example.com/saml2/idp/metadata.php'
            t2 = parse_xml(tmpfile)
            assert t2 is not None
            assert root(t1).get('entityID') == root(t2).get('entityID')
            assert root(t2).get('entityID') == entity_id
        except PipeException:
            pass
        except OSError:
            pass
        finally:
            try:
                os.unlink(tmpfile)
            except OSError:
                pass

    def test_prune(self):
        tmpfile = tempfile.NamedTemporaryFile('w').name
        try:
            self.exec_pipeline(
                f"""
- load:
   - file://{self.datadir}/metadata/test01.xml
- select
- prune:
    - .//{{urn:oasis:names:tc:SAML:metadata:ui}}UIInfo
- publish: {tmpfile}
"""
            )
            t1 = parse_xml(resource_filename("metadata/test01.xml", self.datadir))
            uiinfo = t1.find(".//{urn:oasis:names:tc:SAML:metadata:ui}UIInfo")
            assert uiinfo is not None
            t2 = parse_xml(tmpfile)
            assert t2 is not None
            gone = t2.find(".//{urn:oasis:names:tc:SAML:metadata:ui}UIInfo")
            assert gone is None
        except PipeException:
            pass
        except OSError:
            pass
        finally:
            try:
                os.unlink(tmpfile)
            except Exception:
                pass

    def test_empty_store(self):
        try:
            self.exec_pipeline(
                """
- store
"""
            )
            assert False
        except PipeException:
            pass
        except OSError:
            pass

    def test_empty_store2(self):
        try:
            self.exec_pipeline(
                """
- store:
   directory: /tmp
"""
            )
            assert False
        except PipeException:
            pass
        except OSError:
            pass

    def test_empty_dir_error(self):
        try:
            self.exec_pipeline(
                f"""
- load fail_on_error True:
   - {self.datadir}/empty
"""
            )
        except OSError:
            pass
        assert "no entities found in" in str(self.captured_log_text)

    def test_store_and_retrieve(self):
        tmpdir = tempfile.mkdtemp()
        os.rmdir(tmpdir)  # lets make sure 'store' can recreate it
        try:
            self.exec_pipeline(
                f"""
- load:
   - file://{self.datadir}/metadata/test01.xml
- select
- store:
   directory: {tmpdir}
"""
            )
            t1 = parse_xml(resource_filename("metadata/test01.xml", self.datadir))
            assert t1 is not None
            entity_id = 'https://idp.example.com/saml2/idp/metadata.php'
            sha1id = hash_id(entity_id, prefix=False)
            fn = f"{tmpdir}/{sha1id}.xml"
            assert os.path.exists(fn)
            t2 = parse_xml(fn)
            assert t2 is not None
            assert root(t1).get('entityID') == root(t2).get('entityID')
            assert root(t2).get('entityID') == entity_id
        except OSError:
            pass
        finally:
            shutil.rmtree(tmpdir)

    def test_empty_certreport(self):
        try:
            self.exec_pipeline(
                """
- certreport
"""
            )
            assert False
        except PipeException:
            pass
        except OSError:
            pass

    def test_pick_invalid(self):
        tmpfile = tempfile.NamedTemporaryFile('w').name
        try:
            self.exec_pipeline(
                f"""
- load validate False:
   - {self.datadir}/metadata
- pick:
   - https://idp.example.com/saml2/idp/metadata.php1
- publish: {tmpfile}
"""
            )
            assert False
        except PipeException:
            pass
        except OSError:
            pass
        finally:
            try:
                os.unlink(tmpfile)
            except Exception:
                pass

    def test_blacklist_single_file(self):
        entity = 'https://idp.example.com/saml2/idp/metadata.php'

        # First, load without a filter to ensure the entity is there
        _res, md = self.exec_pipeline(
            f"""
- when batch:
    - load:
        - {self.datadir}/metadata/test01.xml
        """
        )
        assert md.lookup(entity)

        # Then, load with a filter and ensure the entity isn't there anymore
        _res, md = self.exec_pipeline(
            f"""
- when batch:
    - load:
        - {self.datadir}/metadata/ via blacklist_example
- when blacklist_example:
    - fork merge remove:
        - filter:
            - {entity}
"""
        )
        assert not md.lookup(entity)

    def test_blacklist_directory(self):
        """Test filter action when loading all metadata in a directory.

        This test has the side effect of testing some resource option inheritance mechanisms.
        """
        entity = 'https://idp.example.com/saml2/idp/metadata.php'

        # First, load without a filter to ensure the entity is there
        _res, md = self.exec_pipeline(
            f"""
- when batch:
    - load:
        - {self.datadir}/metadata/test01.xml
        """
        )
        assert md.lookup(entity)

        # Then, load with a filter and ensure the entity isn't there anymore
        _res, md = self.exec_pipeline(
            f"""
- when batch:
    - load:
        - {self.datadir}/metadata/ via blacklist_example
- when blacklist_example:
    - fork merge remove:
        - filter:
            - {entity}
"""
        )
        assert not md.lookup(entity)

    def test_bad_namespace(self):
        try:
            _res, _md = self.exec_pipeline(
                f"""
- when batch:
    - load:
        - {self.datadir}/bad_metadata cleanup bad
- when bad:
    - check_xml_namespaces
"""
            )
        except ValueError:
            pass
        assert "Expected exception from bad namespace in"

    def test_parsecopy_(self):
        entity = 'https://idp.example.com/saml2/idp/metadata.php'
        _res, md = self.exec_pipeline(
            f"""
- when batch:
    - load:
        - {self.datadir}/metadata/test01.xml
- map:
     - fork:
       - publish:
"""
        )
        assert "Expected exception from bad namespace in"
        assert md.lookup(entity)

    def test_publish_keeps_xs_xsi_namespace(self):
        """cleanup_namespaces() must not strip prefixes only used inside attribute values.

        Regression test for https://github.com/IdentityPython/pyFF/issues/333: the 'xs'
        prefix in swamid-2.0-test.xml is declared on an EntityDescriptor but only referenced
        from within an xsi:type attribute *value* (e.g. ns3:type="xs:string"), so lxml's
        cleanup_namespaces() considers it unused and removes it, producing invalid metadata.
        """
        entity = 'https://xenosmilus2.umdc.umu.se:8086/coc/sp.xml'
        tmpfile = tempfile.NamedTemporaryFile('w').name
        try:
            self.exec_pipeline(
                f"""
- load:
   - file://{self.datadir}/metadata/swamid-2.0-test.xml
- select
- publish: {tmpfile}
"""
            )
            t2 = parse_xml(tmpfile)
            assert t2 is not None
            entity_elt = t2.find(".//{{{}}}EntityDescriptor[@entityID='{}']".format(NS['md'], entity))
            assert entity_elt is not None
            assert entity_elt.nsmap.get('xs') == NS['xs']
        finally:
            try:
                os.unlink(tmpfile)
            except OSError:
                pass

    def test_publish_keeps_xsd_prefix_qname(self):
        """The xs/xsi hardcoded keep-list is not enough: the XMLSchema namespace can be
        spelled with any prefix a document author chooses.

        Regression test with real-world metadata: test05-xsd-prefix-idp.xml declares the
        XMLSchema namespace as 'xsd' (not 'xs') and uses xsi:type="xsd:string". Before this
        fix, cleanup_namespaces() stripped 'xmlns:xsd' (only 'xs'/'xsi' were hardcoded),
        schema validation then failed on the dangling QName, and filter_invalid silently
        dropped the entity from published metadata entirely.
        """
        entity = (
            'https://auth.funktionstjanster.se/id/proxy/saml2/67cacd06db3b47c951eefdfa/'
            'idp/67cacbb7ef0f342709eefdf6/c/682f0e0f8dc75a89157ed724/authn'
        )
        tmpfile = tempfile.NamedTemporaryFile('w').name
        try:
            # PKCS11 signing uses the owned-string path rather than the native
            # document path. Force the same path here without requiring an HSM.
            with patch.object(builtins, 'is_document_root', return_value=False):
                self.exec_pipeline(
                    f"""
- load:
   - file://{self.datadir}/metadata/test05-xsd-prefix-idp.xml
- select
- finalize:
    cacheDuration: PT5H
    validUntil: P10D
- sign:
    key: {self.private_keyspec}
    cert: {self.public_keyspec}
- publish: {tmpfile}
"""
                )
            t2 = parse_xml(tmpfile)
            assert t2 is not None
            entity_elt = t2.find(".//{{{}}}EntityDescriptor[@entityID='{}']".format(NS['md'], entity))
            assert entity_elt is not None, "entity was dropped - namespace cleanup broke schema validation"
            assert entity_elt.nsmap.get('xsd') == NS['xs']
        finally:
            try:
                os.unlink(tmpfile)
            except OSError:
                pass

    def test_publish_prunes_genuinely_unused_namespace(self):
        """Guard against 'fixing' future namespace reports by weakening cleanup entirely.

        test06-xs-and-xsd-declared.xml declares both 'xs' and 'xsd' bound to the same
        XMLSchema URI, but only 'xs' is ever referenced (via xsi:type="xs:string"). The
        genuinely unused 'xsd' declaration must still be pruned.
        """
        entity = 'https://app.comfact.se/pdss/metadata/d70a69a512a2418f'
        tmpfile = tempfile.NamedTemporaryFile('w').name
        try:
            self.exec_pipeline(
                f"""
- load:
   - file://{self.datadir}/metadata/test06-xs-and-xsd-declared.xml
- select
- publish: {tmpfile}
"""
            )
            t2 = parse_xml(tmpfile)
            assert t2 is not None
            entity_elt = t2.find(".//{{{}}}EntityDescriptor[@entityID='{}']".format(NS['md'], entity))
            assert entity_elt is not None
            assert entity_elt.nsmap.get('xs') == NS['xs']
            assert 'xsd' not in entity_elt.nsmap
        finally:
            try:
                os.unlink(tmpfile)
            except OSError:
                pass

    def test_publish_consolidates_entity_namespaces(self):
        """Regression test for https://github.com/IdentityPython/pyFF/issues/364.

        Entities parsed with generated or per-entity namespace prefixes (e.g. ns0:)
        must consolidate onto the root EntitiesDescriptor bindings (md:, etc.)
        without leaving redundant xmlns declarations on EntityDescriptor elements.
        """
        import re

        entity = 'https://app.comfact.se/pdss/metadata/d70a69a512a2418f'
        src_xml = (
            f'<ns0:EntityDescriptor xmlns:ns0="{NS["md"]}"'
            f' xmlns:ns1="{NS["mdrpi"]}"'
            f' xmlns:unused="urn:example:unused"'
            f' entityID="{entity}">'
            f'<ns0:Extensions>'
            f'<ns1:RegistrationInfo registrationAuthority="https://fed.example.org/"/>'
            f'</ns0:Extensions>'
            f'<ns0:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
            f'<ns0:AssertionConsumerService'
            f' Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"'
            f' Location="https://sp.example.org/acs" index="0"/>'
            f'</ns0:SPSSODescriptor>'
            f'</ns0:EntityDescriptor>'
        )
        srcfile = tempfile.NamedTemporaryFile('w', suffix='.xml', delete=False)
        srcfile.write(src_xml)
        srcfile.close()
        tmpfile = tempfile.NamedTemporaryFile('w', suffix='.xml', delete=False)
        tmpfile.close()
        try:
            self.exec_pipeline(
                f"""
- load:
   - file://{srcfile.name}
- select
- publish: {tmpfile.name}
"""
            )
            raw = open(tmpfile.name, encoding='utf-8').read()
            m = re.search(r'<md:EntitiesDescriptor\b[^>]*>', raw)
            assert m is not None, raw[:300]
            body = raw[m.end() :]
            assert 'ns0:' not in raw
            assert 'ns1:' not in raw
            assert 'unused' not in raw
            assert not re.search(r'\sxmlns(?::[A-Za-z0-9_.-]+)?=', body), body[:400]
            assert '<md:EntityDescriptor ' in body
            assert '<mdrpi:RegistrationInfo ' in body
        finally:
            for path in (srcfile.name, tmpfile.name):
                try:
                    os.unlink(path)
                except OSError:
                    pass

    def test_xslt_cleanup_keeps_xsi_type_prefixes(self):
        """XSLT-rewritten metadata must stay well-formed when attributes use xsi:/xsd: prefixes.

        eIDAS middleware metadata (test07-xsi-type-middleware.xml) uses
        xsi:type="xsd:string". Running it through an xslt step must not produce output
        with an undeclared prefix ("Undeclared namespace prefix: xsi"), which broke
        loading in pyuppsala (https://github.com/kushaldas/pyuppsala/issues/36).
        """
        entity = 'https://test.demw.eidas.swedenconnect.se/eidas-middleware/Metadata'
        xsi_type = '{http://www.w3.org/2001/XMLSchema-instance}type'
        tmpfile = tempfile.NamedTemporaryFile('w').name
        try:
            self.exec_pipeline(
                f"""
- when clean:
    - xslt:
       stylesheet: tidy.xsl
    - check_xml_namespaces
    - break
- load:
   - file://{self.datadir}/metadata/test07-xsi-type-middleware.xml cleanup clean
- select
- publish: {tmpfile}
"""
            )
            t2 = parse_xml(tmpfile)
            assert t2 is not None
            entity_elt = t2.find(".//{{{}}}EntityDescriptor[@entityID='{}']".format(NS['md'], entity))
            assert entity_elt is not None, "entity was dropped after the xslt step"
            typed = entity_elt.findall(".//*[@{http://www.w3.org/2001/XMLSchema-instance}type]")
            assert typed, "xsi:type attributes were lost or lost their namespace"
            assert all(e.get(xsi_type) == 'xsd:string' for e in typed)
        finally:
            try:
                os.unlink(tmpfile)
            except OSError:
                pass

    def test_wsfed_type_prefix_survives(self):
        """A complex-type xsi:type prefix (as opposed to a datatype prefix like xs/xsd)
        needs no special-casing: real WS-Fed metadata also carries elements in that
        namespace (e.g. fed:TokenTypesOffered), so lxml already sees the prefix as used.
        """
        entity = 'http://idp.chalmers.se/adfs/services/trust'
        tmpfile = tempfile.NamedTemporaryFile('w').name
        try:
            self.exec_pipeline(
                f"""
- load:
   - file://{self.datadir}/metadata/swamid-2.0-test.xml
- select
- publish: {tmpfile}
"""
            )
            t2 = parse_xml(tmpfile)
            assert t2 is not None
            entity_elt = t2.find(".//{{{}}}EntityDescriptor[@entityID='{}']".format(NS['md'], entity))
            assert entity_elt is not None
            role_elt = entity_elt.find("{{{}}}RoleDescriptor".format(NS['md']))
            assert role_elt is not None
            assert role_elt.nsmap.get('fed') == 'http://docs.oasis-open.org/wsfed/federation/200706'
        finally:
            try:
                os.unlink(tmpfile)
            except OSError:
                pass

    def test_discojson_sp(self):
        with patch.multiple("sys", exit=self.sys_exit):
            tmpdir = tempfile.mkdtemp()
            os.rmdir(tmpdir)  # lets make sure 'store' can recreate it
            try:
                self.exec_pipeline(
                    f"""
- load:
   - file://{self.datadir}/metadata/test02-sp.xml
- select
- discojson_sp
- publish:
    output: {tmpdir}/disco_sp.json
    raw: true
    update_store: false
"""
                )
                fn = f"{tmpdir}/disco_sp.json"
                assert os.path.exists(fn)
                with open(fn) as f:
                    sp_json = json.load(f)

                assert 'https://example.com.com/shibboleth' in str(sp_json)
                assert len(sp_json) == 2
                example_sp_json = sp_json[0]
                assert 'extra_md' not in example_sp_json
                assert 'customer' in example_sp_json['profiles']
                customer_tinfo = example_sp_json['profiles']['customer']
                assert customer_tinfo['entity'][0] == {'entity_id': 'https://example.org/idp.xml', 'include': True}
                assert customer_tinfo['entities'][0] == {
                    'select': 'http://www.swamid.se/',
                    'match': 'registrationAuthority',
                    'include': True,
                }
                assert customer_tinfo['fallback_handler'] == {
                    'profile': 'href',
                    'handler': 'https://www.example.org/about',
                }

                example_sp_json_2 = sp_json[1]
                assert 'incommon-wayfinder' in example_sp_json_2['profiles']
                tinfo = example_sp_json_2['profiles']['incommon-wayfinder']
                assert tinfo['entities'][0] == {
                    'select': 'https://mdq.incommon.org/entities',
                    'match': 'md_source',
                    'include': True,
                }
                assert tinfo['strict']
            except OSError:
                pass
            finally:
                shutil.rmtree(tmpdir)

    def test_discojson_sp_trustinfo_in_attr(self):
        with patch.multiple("sys", exit=self.sys_exit):
            tmpdir = tempfile.mkdtemp()
            os.rmdir(tmpdir)  # lets make sure 'store' can recreate it
            try:
                self.exec_pipeline(
                    f"""
- load:
   - file://{self.datadir}/metadata/test-sp-trustinfo-in-attr.xml
- select
- discojson_sp_attr
- publish:
    output: {tmpdir}/disco_sp_attr.json
    raw: true
    update_store: false
"""
                )
                fn = f"{tmpdir}/disco_sp_attr.json"
                assert os.path.exists(fn)
                with open(fn) as f:
                    sp_json = json.load(f)

                assert 'https://example.com/shibboleth' in str(sp_json)
                example_sp_json = sp_json[0]
                assert 'incommon-wayfinder' in example_sp_json['profiles']
                tinfo = example_sp_json['profiles']['incommon-wayfinder']
                assert tinfo['entities'][0] == {
                    'select': 'https://mdq.incommon.org/entities',
                    'match': 'md_source',
                    'include': True,
                }
                assert tinfo['strict']
            except OSError:
                pass
            finally:
                shutil.rmtree(tmpdir)

    def test_discojson_sp_trustinfo_in_attr_broken_base64(self):
        with patch.multiple("sys", exit=self.sys_exit):
            tmpdir = tempfile.mkdtemp()
            os.rmdir(tmpdir)  # lets make sure 'store' can recreate it
            try:
                self.exec_pipeline(
                    f"""
- load:
   - file://{self.datadir}/metadata/test-sp-trustinfo-in-attr-broken-base64.xml
- select
- discojson_sp_attr
- publish:
    output: {tmpdir}/disco_sp_attr.json
    raw: true
    update_store: false
"""
                )
                fn = f"{tmpdir}/disco_sp_attr.json"
                assert os.path.exists(fn)
                with open(fn) as f:
                    sp_json = json.load(f)

                assert 'https://ok.org/shibboleth' in str(sp_json)
            except OSError:
                pass
            finally:
                shutil.rmtree(tmpdir)

    def test_discojson_scoped_display_name(self):
        with patch.multiple("sys", exit=self.sys_exit):
            tmpdir = tempfile.mkdtemp()
            os.rmdir(tmpdir)  # lets make sure 'store' can recreate it
            try:
                self.exec_pipeline("""
- load:
   - file://%s/metadata/test-scoped-display-name.xml
- select
- discojson
- publish:
    output: %s/disco.json
    raw: true
    update_store: false
""" % (self.datadir, tmpdir))
                fn = "%s/disco.json" % tmpdir
                assert os.path.exists(fn)
                with open(fn, 'r') as f:
                    idps_json = json.load(f)

                idp_json = idps_json[0]
                assert idp_json['title'] == 'Example University'
                assert idp_json['title_langs']['sv'] == 'Example universitet'
                assert idp_json['title_langs']['en'] == 'Example University'
                assert idp_json['descr'] == 'Identity Provider for Example University'
                assert idp_json['descr_langs']['sv'] == 'Identity Provider för Example universitet'
                assert idp_json['descr_langs']['en'] == 'Identity Provider for Example University'
                assert idp_json['keywords'] == 'example'
            except IOError:
                pass
            finally:
                shutil.rmtree(tmpdir)

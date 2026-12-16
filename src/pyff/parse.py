import os
from abc import ABC
from collections import deque
from typing import Any, Optional
from urllib.parse import quote as urlescape

from pydantic import BaseModel, Field

from pyff.constants import NS
from pyff.logs import get_log
from pyff.resource import Resource, ResourceInfo

# cert_dict replaces xmlsec.crypto.CertDict (fingerprint -> cert mapping).
from pyff.utils import b64_to_pem, cert_dict, find_matching_files, parse_xml, root, unicode_stream, utc_now

__author__ = 'leifj'

log = get_log(__name__)


class ParserInfo(BaseModel):
    description: str
    expiration_time: str  # TODO: Change expiration_time into a datetime
    validation_errors: dict[str, Any] = Field({})

    def to_dict(self):
        def _format_key(k: str) -> str:
            # Turn expiration_time into 'Expiration Time'
            return k.replace('_', ' ').title()

        res = {_format_key(k): v for k, v in self.model_dump().items()}
        return res


ResourceInfo.model_rebuild()


class ParserException(Exception):
    def __init__(self, msg, wrapped=None, data=None):
        self._wraped = wrapped
        self._data = data
        super(self.__class__, self).__init__(msg)

    def raise_wraped(self):
        raise self._wraped


class PyffParser(ABC):
    def to_json(self):
        return str(self)

    def magic(self, content: str):
        """Return True if this parser is applicable to this content"""
        raise NotImplementedError()

    def parse(self, resource: Resource, content: str) -> ParserInfo:
        """Initialise/update a resource based on this content, returning information about it"""
        raise NotImplementedError()


class NoParser(PyffParser):
    def __init__(self):
        pass

    def __str__(self):
        return "Not a supported type"

    def magic(self, content: str) -> bool:
        return True

    def parse(self, resource: Resource, content: str) -> ParserInfo:
        raise ParserException(f"No matching parser found for {resource.url}")


class DirectoryParser(PyffParser):
    def __init__(self, extensions):
        self.extensions = extensions

    def __str__(self):
        return "Directory"

    def magic(self, content: str) -> bool:
        return os.path.isdir(content)

    def parse(self, resource: Resource, content: str) -> ParserInfo:
        resource.children = deque()
        info = ParserInfo(description='Directory', expiration_time='never expires')
        n = 0
        for fn in find_matching_files(content, self.extensions):
            child_opts = resource.opts.model_copy(update={'alias': None})
            resource.add_child("file://" + urlescape(fn), child_opts)
            n += 1

        if n == 0:
            raise OSError(f"no entities found in {content}")

        resource.never_expires = True
        resource.expire_time = None
        resource.last_seen = utc_now().replace(microsecond=0)

        return info


class XRDParser(PyffParser):
    def __init__(self):
        pass

    def __str__(self):
        return "XRD"

    def magic(self, content: str) -> bool:
        return 'XRD' in content

    def parse(self, resource: Resource, content: str) -> ParserInfo:
        info = ParserInfo(description='XRD links', expiration_time='never expires')
        t = parse_xml(unicode_stream(content))

        _relt = root(t)
        for xrd in t.iter("{{{}}}XRD".format(NS['xrd'])):
            for link in xrd.findall(".//{{{}}}Link[@rel='{}']".format(NS['xrd'], NS['md'])):
                link_href = link.get("href")
                certs = cert_dict(link)
                if certs:
                    log.debug(f"XRD: {link_href} verified by {', '.join(certs.keys())}")
                else:
                    log.debug(f"XRD: {link_href} has no certificate, not verified")
                # The Link's certificates are the trusted signers; all of them are accepted so that a key rollover
                # can list both the old and the new certificate. Without one the metadata is not verified, rather
                # than with the verify option of the XRD itself.
                child_opts = resource.opts.model_copy(
                    update={'alias': None, 'verify': [b64_to_pem(cert_b64) for cert_b64 in certs.values()] or None}
                )
                resource.add_child(link_href, child_opts)
        resource.last_seen = utc_now().replace(microsecond=0)
        resource.expire_time = None
        resource.never_expires = True
        return info


_parsers: list[PyffParser] = [XRDParser(), DirectoryParser(['xml']), NoParser()]


def add_parser(parser):
    _parsers.insert(0, parser)


def parse_resource(resource: Resource, content: str | bytes) -> Optional[ParserInfo]:
    """Dispatch fetched resource *content* to the first registered parser whose ``magic`` matches.

    Parsers that declare ``accepts_bytes = True`` (such as
    :class:`~pyff.samlmd.SAMLMetadataResourceParser`) receive raw UTF-8/ASCII
    ``bytes`` directly so XML payloads skip an intermediate decode-to-``str``
    and re-encode-to-``bytes`` roundtrip. Text-only parsers lazily share a
    single UTF-8 decoding of *content*.
    """
    text: Optional[str] = None
    for parser in _parsers:
        if isinstance(content, bytes) and not getattr(parser, 'accepts_bytes', False):
            # Lazily decode once if a text-only parser inspects raw bytes.
            if text is None:
                text = content.decode('utf-8')
            candidate: str | bytes = text
        else:
            candidate = content
        if parser.magic(candidate):
            resource.last_parser = parser
            return parser.parse(resource, candidate)
    return None

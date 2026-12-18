import base64
import io

import pytest
from PIL import Image

from open_webui.ext.image_edit_normalization import _normalize_data_url_to_png_bytes


def _data_url(fmt):
    buf = io.BytesIO()
    Image.new('RGB', (2, 2)).save(buf, format=fmt)
    return 'data:image/x;base64,' + base64.b64encode(buf.getvalue()).decode()


def test_allowed_format_is_normalized_to_png():
    assert _normalize_data_url_to_png_bytes(_data_url('JPEG')).startswith(b'\x89PNG')


def test_format_outside_allowlist_is_rejected():
    with pytest.raises(ValueError, match='Unsupported image format'):
        _normalize_data_url_to_png_bytes(_data_url('PCX'))

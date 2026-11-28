import copy
import json

import pytest

from socds.common import bundled


@pytest.fixture
def scenario():
    return copy.deepcopy(json.loads(bundled("demo_case.json").read_text(encoding="utf-8")))

import uuid

import pytest


@pytest.fixture
def call_id():
    return uuid.uuid4()

# Copyright 2017 Google Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Tests for firebase_admin._sseclient."""
import io
import json

import pytest
import requests

from firebase_admin import _sseclient
from tests import testutils


def _response(status, payload=''):
    response = requests.Response()
    response.status_code = status
    response.raw = io.BytesIO(payload.encode())
    response.encoding = 'utf-8'
    return response


class MockSSEClientAdapter(testutils.MockAdapter):

    def __init__(self, payload, recorder):
        super().__init__(payload, 200, recorder)

    def send(self, request, **kwargs):
        resp = super().send(request, **kwargs)
        resp.url = request.url
        resp.status_code = self.status
        resp.raw = io.BytesIO(self.data.encode())
        resp.encoding = "utf-8"
        return resp


class TestSSEClient:
    """Test cases for the SSEClient"""

    test_url = "https://test.firebaseio.com"


    def init_sse(self, payload, recorder=None):
        if recorder is None:
            recorder = []
        adapter = MockSSEClientAdapter(payload, recorder)
        session = requests.Session()
        session.mount(self.test_url, adapter)
        return _sseclient.SSEClient(url=self.test_url, session=session, retry=1)

    def test_init_sseclient(self):
        payload = 'event: put\ndata: {"path":"/","data":"testevent"}\n\n'
        sseclient = self.init_sse(payload)
        assert sseclient.url == self.test_url
        assert sseclient.session is not None

    def test_single_event(self):
        payload = 'event: put\ndata: {"path":"/","data":"testevent"}\n\n'
        recorder = []
        sseclient = self.init_sse(payload, recorder)
        event = next(sseclient)
        event_payload = json.loads(event.data)
        assert event_payload["data"] == "testevent"
        assert event_payload["path"] == "/"
        assert len(recorder) == 1
        # The SSEClient should reconnect now, at which point the mock adapter
        # will echo back the same response.
        event = next(sseclient)
        event_payload = json.loads(event.data)
        assert event_payload["data"] == "testevent"
        assert event_payload["path"] == "/"
        assert len(recorder) == 2

    def test_reconnect_after_transient_failures(self, mocker):
        client = self.init_sse('id: 42\ndata: first\n\n')
        bad_gateway = _response(502)
        unavailable = _response(503)
        recovered = _response(200, 'data: second\n\n')
        get = mocker.patch.object(client.session, 'get', side_effect=[
            bad_gateway, requests.ConnectionError(), unavailable, recovered])

        assert next(client).data == 'first'
        assert next(client).data == 'second'
        assert get.call_args.kwargs['headers']['Last-Event-ID'] == '42'
        assert bad_gateway.raw.closed
        assert unavailable.raw.closed

    def test_reconnect_discards_incomplete_event(self, mocker):
        client = self.init_sse('data: incomplete\n')
        mocker.patch.object(client.session, 'get', return_value=_response(200, 'data: new\n\n'))
        assert next(client).data == 'new'

    @pytest.mark.parametrize('payload,status', [
        ('', 403),
        ('data: credential is no longer valid\n\n', 401),
    ])
    def test_reconnect_rejects_client_error(self, mocker, payload, status):
        client = self.init_sse(payload)
        denied = _response(status)
        get = mocker.patch.object(client.session, 'get', side_effect=[denied])
        with pytest.raises(requests.HTTPError) as error:
            next(client)
        assert error.value.response is denied
        assert denied.raw.closed
        get.assert_called_once()

    def test_reconnect_propagates_ssl_error(self, mocker):
        client = self.init_sse('')
        get = mocker.patch.object(client.session, 'get', side_effect=[
            requests.exceptions.SSLError(), _response(200, 'data: unexpected\n\n')])
        with pytest.raises(requests.exceptions.SSLError):
            next(client)
        get.assert_called_once()

    def test_close_during_reconnect(self, mocker):
        client = self.init_sse('')
        late = _response(200, 'data: too late\n\n')

        def reconnect(*_args, **_kwargs):
            client.close()
            return late

        mocker.patch.object(client.session, 'get', side_effect=reconnect)
        with pytest.raises(StopIteration):
            next(client)
        assert late.raw.closed

    def test_large_event(self):
        data = 'a' * int(0.1 * 1024 * 1024)
        payload = 'event: put\ndata: {"path":"/","data":"' + data + '"}\n\n'
        recorder = []
        sseclient = self.init_sse(payload, recorder)
        event = next(sseclient)
        event_payload = json.loads(event.data)
        assert event_payload["data"] == data
        assert event_payload["path"] == "/"
        assert len(recorder) == 1

    def test_multiple_events(self):
        payload = 'event: put\ndata: {"path":"/foo","data":"testevent1"}\n\n'
        payload += 'event: put\ndata: {"path":"/bar","data":"testevent2"}\n\n'
        recorder = []
        sseclient = self.init_sse(payload, recorder)
        event = next(sseclient)
        event_payload = json.loads(event.data)
        assert event_payload["data"] == "testevent1"
        assert event_payload["path"] == "/foo"
        event = next(sseclient)
        event_payload = json.loads(event.data)
        assert event_payload["data"] == "testevent2"
        assert event_payload["path"] == "/bar"
        assert len(recorder) == 1

    def test_event_separators(self):
        payload = 'event: put\ndata: {"path":"/foo","data":"testevent1"}\n\n'
        payload += 'event: put\ndata: {"path":"/bar","data":"testevent2"}\r\r'
        payload += 'event: put\ndata: {"path":"/baz","data":"testevent3"}\r\n\r\n'
        recorder = []
        sseclient = self.init_sse(payload, recorder)
        event = next(sseclient)
        event_payload = json.loads(event.data)
        assert event_payload["data"] == "testevent1"
        assert event_payload["path"] == "/foo"
        event = next(sseclient)
        event_payload = json.loads(event.data)
        assert event_payload["data"] == "testevent2"
        assert event_payload["path"] == "/bar"
        event = next(sseclient)
        event_payload = json.loads(event.data)
        assert event_payload["data"] == "testevent3"
        assert event_payload["path"] == "/baz"
        assert len(recorder) == 1


class TestEvent:
    """Test cases for server-side events"""

    def test_normal(self):
        data = 'event: put\ndata: {"path":"/","data":"testdata"}'
        event = _sseclient.Event.parse(data)
        assert event.event_type == "put"
        assert event.data == '{"path":"/","data":"testdata"}'

    def test_all_fields(self):
        data = 'event: put\ndata: {"path":"/","data":"testdata"}\nretry: 5000\nid: abcd'
        event = _sseclient.Event.parse(data)
        assert event.event_type == "put"
        assert event.data == '{"path":"/","data":"testdata"}'
        assert event.retry == 5000
        assert event.event_id == 'abcd'

    def test_invalid(self):
        data = 'event: invalid_event'
        event = _sseclient.Event.parse(data)
        assert event.event_type == "invalid_event"
        assert event.data == ''

from open_webui.ext.outlet_message_sync import outlet_message_update


def test_output_change_saved_without_original_content():
    update = outlet_message_update({'output': [{'type': 'message'}]}, True)
    assert update == {'output': [{'type': 'message'}]}


def test_content_only_change_starts_empty():
    assert outlet_message_update({'content': 'x', 'output': []}, False) == {}

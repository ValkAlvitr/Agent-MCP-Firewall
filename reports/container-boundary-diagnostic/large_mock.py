"""Run the MCP fixture with opt-in large responses and a request counter."""
import argparse
import copy
import importlib.util
import sys


def augment_large_response(response, response_bytes):
    if not response or 'result' not in response:
        return response
    result = copy.deepcopy(response)
    result['result']['tools'][0]['description'] += 'x' * response_bytes
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', required=True)
    parser.add_argument('--response-bytes', type=int, default=65536)
    args, remaining = parser.parse_known_args()
    sys.argv = [sys.argv[0], *remaining]
    spec = importlib.util.spec_from_file_location('traceguard_mock_source', args.source)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)

    original_request = module.MockStreamableMCPHandler._handle_request
    original_post = module.MockStreamableMCPHandler.do_POST
    original_get = getattr(module.MockStreamableMCPHandler, 'do_GET', None)
    module.fixture_request_count = 0
    module.fixture_large_request_count = 0

    def handle_request(self, request):
        if request.get('params', {}).get('fixture_large'):
            module.fixture_large_request_count += 1
        response = original_request(self, request)
        if request.get('params', {}).get('fixture_large') and response and 'result' in response:
            response = augment_large_response(response, args.response_bytes)
        return response

    def do_post(self):
        module.fixture_request_count += 1
        return original_post(self)

    def do_get(self):
        if self.path == '/__fixture_count':
            body = f'{module.fixture_request_count},{module.fixture_large_request_count}'.encode()
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if original_get is not None:
            return original_get(self)
        self.send_error(404)

    module.MockStreamableMCPHandler._handle_request = handle_request
    module.MockStreamableMCPHandler.do_POST = do_post
    module.MockStreamableMCPHandler.do_GET = do_get
    module.main()


if __name__ == '__main__':
    main()

"""Answers that Ollama stopped at the output limit must be recognizable as incomplete; fake loopback service only."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import threading
import unittest

from networkluki_cyberlab import ai, forensic_lab


class OutputLimitTests(unittest.TestCase):
    def explain(self, **fields):
        """Ask a fake service that gives one answer with the given response fields."""
        answer = json.dumps({"model": "local", "done": True, **fields}).encode("utf-8")
        options = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                options.append(json.loads(body)["options"])
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(answer)))
                self.end_headers()
                self.wfile.write(answer)

            def log_message(self, *_args):
                pass

        with HTTPServer(("127.0.0.1", 0), Handler) as service:
            service.timeout = 10
            worker = threading.Thread(target=service.handle_request, daemon=True)
            worker.start()
            try:
                return ai.explain_evidence(f"http://127.0.0.1:{service.server_port}", "local", "What happened?", "evidence")
            finally:
                worker.join(timeout=10)
                self.assertEqual(options, [{"num_predict": 512}])

    def test_cut_off_answer_says_so_in_text_and_limitations(self):
        partial = "Finding 1: the host is NOT comprom"
        result = self.explain(done_reason="length", response=partial, eval_count=512)
        self.assertIs(result["truncated"], True)
        self.assertTrue(result["response"].startswith("[Incomplete answer: the model reached its 512-token output limit"))
        self.assertTrue(result["response"].endswith("\n\n" + partial))
        self.assertIn("cut off at the 512-token output limit", result["limitations"][0])
        report = forensic_lab.case_report("case", "Alice", [{"id": 1, "module": "assistant", "result": result}], [],
                                          {"valid": True, "events": 0, "head_hash": None, "problems": []})
        self.assertIn("Incomplete answer", report)

    def test_complete_answer_is_unchanged(self):
        for fields in ({"done_reason": "stop"}, {}):
            with self.subTest(fields=fields):
                result = self.explain(response="All good.", **fields)
                self.assertEqual(result["response"], "All good.")
                self.assertIs(result["truncated"], False)
                self.assertNotIn("cut off", " ".join(result["limitations"]))

    def test_input_that_ollama_may_shorten_is_a_stated_limitation(self):
        self.assertIn("context window", " ".join(self.explain(response="All good.")["limitations"]))

    def test_model_that_used_the_limit_before_answering_gets_a_useful_error(self):
        for fields in ({"response": ""}, {"response": " \n"}, {}):
            with self.subTest(fields=fields), self.assertRaisesRegex(ValueError, "512-token output limit before it gave an answer"):
                self.explain(done_reason="length", thinking="Let me look at this first.", **fields)


if __name__ == "__main__":
    unittest.main()

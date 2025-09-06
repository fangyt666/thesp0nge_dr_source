import re
import logging

logger = logging.getLogger(__name__)

class XSSDetector:
    BUILTIN_AST_SINK = ["print", "write"]
    BUILTIN_REGEX_PATTERNS = [
        re.compile(r'<script>.*?</script>', re.IGNORECASE),
        re.compile(r'javascript:', re.IGNORECASE),
        re.compile(r'on\w+=', re.IGNORECASE)
    ]

    def __init__(self):
        self.ast_mode = False
        self.ast_sink = self.BUILTIN_AST_SINK
        self.regex_patterns = self.BUILTIN_REGEX_PATTERNS

    def detect(self, file_object):
        vulnerabilities = []
        for pattern in self.regex_patterns:
            for match in pattern.finditer(file_object.content):
                vulnerabilities.append({
                    "file": file_object.path,
                    "vuln_type": "XSS",
                    "match": match.group(),
                    "line": file_object.content.count('\n', 0, match.start()) + 1
                })
        return vulnerabilities

    def detect_ast_from_tree(self, file_object, ast_tree):
        # Placeholder for AST-based detection logic
        return []
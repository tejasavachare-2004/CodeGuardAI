
from integrations.diff_parser import (
    extract_changed_lines,
    get_changed_ranges,
)


def test_extract_changed_lines():
    patch = """@@ -1,4 +1,5 @@
 def login():
     username = "admin"
+    password = "12345"
+    print(password)
     return True
"""

    result = extract_changed_lines(patch)

    assert result == [3, 4]


def test_extract_changed_lines_with_deletion():
    patch = """@@ -1,4 +1,3 @@
 def login():
-    old_code()
     username = "admin"
+    password = "secret"
"""

    result = extract_changed_lines(patch)

    assert result == [3]


def test_get_changed_ranges():
    patch = """@@ -1,8 +1,9 @@
 line1
+line2
+line3
 line4
 line5
+line6
 line7
"""

    result = get_changed_ranges(patch)

    assert result == [(2, 3), (6, 6)]


def test_empty_patch():
    assert extract_changed_lines("") == []
    assert get_changed_ranges("") == []


def test_none_patch():
    assert extract_changed_lines(None) == []
    assert get_changed_ranges(None) == []

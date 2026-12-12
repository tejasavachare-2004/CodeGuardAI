
import re


def extract_changed_lines(patch: str) -> list[int]:
    """
    Extract added or modified line numbers
    from a GitHub unified diff patch.
    """

    if not patch:
        return []

    changed_lines = []
    new_line_number = None

    for line in patch.splitlines():

        # Find the beginning of a diff hunk.
        if line.startswith("@@"):
            match = re.search(
                r"\+(\d+)(?:,\d+)? @@",
                line,
            )

            if match:
                new_line_number = int(match.group(1))

            continue

        if new_line_number is None:
            continue

        # Ignore file headers.
        if line.startswith("+++"):
            continue

        # Added line.
        if line.startswith("+"):
            changed_lines.append(new_line_number)
            new_line_number += 1

        # Deleted line: no new-file line number.
        elif line.startswith("-"):
            continue

        # Context line.
        elif line.startswith(" "):
            new_line_number += 1

    return changed_lines


def get_changed_ranges(patch: str) -> list[tuple[int, int]]:
    """
    Convert changed line numbers into continuous ranges.
    """

    lines = sorted(set(extract_changed_lines(patch)))

    if not lines:
        return []

    ranges = []
    start = lines[0]
    end = lines[0]

    for line_number in lines[1:]:
        if line_number == end + 1:
            end = line_number
        else:
            ranges.append((start, end))
            start = line_number
            end = line_number

    ranges.append((start, end))

    return ranges

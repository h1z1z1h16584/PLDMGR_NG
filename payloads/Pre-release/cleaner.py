import argparse
import os
import re
import sys

BASE_PAYLOAD_DIR = "payloads"
VALID_EXTENSIONS = (".elf", ".bin", ".prx", ".lua")
SKIP_DIRS = {"~ Archived", "Archived", "static"}


def parse_version_tokens(version_str: str):
    """
    Tokenizes versions into comparable tuples matching Payload Manager rules:
      - strips leading v/V
      - numeric runs compare higher than alpha runs at the same slot
      - missing numeric sub-version > missing alpha pre-release tag
    """
    v = version_str.strip()
    v = re.sub(r"^[vV]+", "", v)
    parts = re.split(r"[._-]+", v)
    tokens = []

    for part in parts:
        if not part:
            continue
        for chunk in re.findall(r"\d+|[a-zA-Z]+", part):
            if chunk.isdigit():
                tokens.append((1, int(chunk), ""))
            else:
                tokens.append((0, 0, chunk.lower()))

    return tuple(tokens)


def normalize_token_key(filename: str):
    """
    Splits a payload filename into:
      - group_key: (base_name, ext, is_prerelease)
      - version_key: tokenized version tuple for comparison
    """
    stem, ext = os.path.splitext(filename)
    ext = ext.lower()

    is_prerelease = bool(re.search(r"\[pre-?release\]", stem, re.IGNORECASE))
    cleaned = re.sub(r"\s*\[pre-?release\]\s*", "", stem, flags=re.IGNORECASE).strip()

    # Collapse duplicated suffixes like Foo-1.2.3_v1.2.3 -> Foo-1.2.3
    cleaned = re.sub(
        r"([_\-]v?\d+(?:[._-][0-9a-zA-Z]+)*)_[vV]?\1$",
        r"\1",
        cleaned,
    )

    # Extract trailing version/pre-release suffix
    version_match = re.search(
        r"[_\-]?v?\d+(?:[._-](?:beta|alpha|rc|preview|test|fix|mtk|\d+)[0-9a-zA-Z]*)*$",
        cleaned,
        re.IGNORECASE,
    )

    if version_match:
        raw_version = version_match.group(0).lstrip("_-")
        base_name = cleaned[: version_match.start()]
    else:
        raw_version = "0"
        base_name = cleaned

    # Strip platform/channel tokens that shouldn't split the same payload family
    base_name = re.sub(r"(?:^|[_\-\s])(ps5|ps4)(?=$|[_\-\s])", "", base_name, flags=re.IGNORECASE)
    base_name = re.sub(
        r"(?:^|[_\-\s])(beta|alpha|rc|preview|test|mtk-test|mtk)(?=$|[_\-\s])",
        "",
        base_name,
        flags=re.IGNORECASE,
    )
    base_name = re.sub(r"[^a-zA-Z0-9]+", "", base_name).lower()

    return (base_name, ext, is_prerelease), parse_version_tokens(raw_version)


def should_skip_dir(rel_dir: str) -> bool:
    parts = set(rel_dir.replace("\\", "/").split("/"))
    return bool(parts & SKIP_DIRS)


def collect_candidates(base_dir: str):
    groups = {}

    for root, dirs, files in os.walk(base_dir):
        rel_root = os.path.relpath(root, base_dir)
        if rel_root != "." and should_skip_dir(rel_root):
            dirs[:] = []
            continue

        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]

        for fname in sorted(files):
            if not fname.lower().endswith(VALID_EXTENSIONS):
                continue

            full_path = os.path.join(root, fname)
            base_key, ver_key = normalize_token_key(fname)
            folder_key = "" if rel_root == "." else rel_root.replace("\\", "/")
            group_id = (folder_key, base_key[0], base_key[1], base_key[2])

            groups.setdefault(group_id, []).append((ver_key, fname, full_path))

    return groups


def main():
    parser = argparse.ArgumentParser(
        description="Delete older duplicate payload builds while keeping the latest version."
    )
    parser.add_argument(
        "--dir",
        default=BASE_PAYLOAD_DIR,
        help="Payload root directory (default: payloads)",
    )
    parser.add_argument(
        "--keep",
        type=int,
        default=1,
        help="How many latest versions to keep per payload (default: 1)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print what would be deleted without removing files",
    )
    args = parser.parse_args()

    if not os.path.isdir(args.dir):
        print(f"Error: directory '{args.dir}' not found.")
        sys.exit(1)

    if args.keep < 1:
        print("Error: --keep must be at least 1.")
        sys.exit(1)

    groups = collect_candidates(args.dir)
    deleted_count = 0

    for group_id, items in sorted(groups.items()):
        if len(items) <= args.keep:
            continue

        items.sort(key=lambda x: (x[0], x[1]), reverse=True)
        to_keep = items[: args.keep]
        to_delete = items[args.keep :]

        folder_key, base_name, ext, is_pre = group_id
        label = f"{folder_key}/{base_name}{ext}" + (" [Pre-release]" if is_pre else "")
        print(f"\nGroup: {label}")
        print(f"  Keeping:  {', '.join(x[1] for x in to_keep)}")

        for _, fname, full_path in to_delete:
            if args.dry_run:
                print(f"  [dry-run] Would delete: {full_path}")
            else:
                os.remove(full_path)
                print(f"  [-] Deleted: {full_path}")
            deleted_count += 1

    action = "Would delete" if args.dry_run else "Deleted"
    print(f"\nDone. {action} {deleted_count} duplicate file(s).")


if __name__ == "__main__":
    main()

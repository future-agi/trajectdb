#!/usr/bin/env python3
"""Base images and third-party sandbox images name a tag and the digest it stood for."""

import unittest

import yaml

from chart_render import CHART_DIR, REPO_ROOT, SANDBOX_DIR, load_yaml

PINNED = r"^[^\s:@]+:[A-Za-z0-9_.-]+@sha256:[0-9a-f]{64}$"
DOCKERFILES = ("Dockerfile", "deploy/Dockerfile.prebuilt", "studio/Dockerfile")


def base_images(path):
    """Images named by FROM lines, without references to an earlier build stage."""
    stages, images = set(), []
    for line in path.read_text(encoding="utf-8").splitlines():
        words = line.split()
        if not words or words[0].upper() != "FROM":
            continue
        words = [w for w in words[1:] if not w.startswith("--")]
        if words[0] not in stages:
            images.append(words[0])
        if len(words) == 3 and words[1].upper() == "AS":
            stages.add(words[2])
    return images


def images_in(node):
    if isinstance(node, dict):
        for key, value in node.items():
            if key in ("containers", "initContainers") and isinstance(value, list):
                yield from (c["image"] for c in value)
            else:
                yield from images_in(value)
    elif isinstance(node, list):
        for item in node:
            yield from images_in(item)


class TestImageDigests(unittest.TestCase):
    def test_every_base_image_is_pinned_by_digest(self):
        found = [(name, image) for name in DOCKERFILES for image in base_images(REPO_ROOT / name)]
        self.assertEqual(len(found), 4, found)
        for name, image in found:
            with self.subTest(file=name, image=image):
                self.assertRegex(image, PINNED)

    def test_third_party_sandbox_images_are_pinned_by_digest(self):
        values = yaml.safe_load((CHART_DIR / "values.yaml").read_text(encoding="utf-8"))
        own = values["image"]["repository"]
        images = [
            image
            for path in sorted(SANDBOX_DIR.glob("*.yaml"))
            for doc in load_yaml(path)
            for image in images_in(doc)
            if not image.startswith(own)
        ]
        self.assertGreaterEqual(len(images), 3)
        for image in images:
            with self.subTest(image=image):
                self.assertRegex(image, PINNED)


if __name__ == "__main__":
    unittest.main()

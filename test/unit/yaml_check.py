# Copyright (c) 2026 Cisco and/or its affiliates.
#
# This software is licensed to you under the terms of the Cisco Sample
# Code License, Version 1.1 (the "License"). You may obtain a copy of the
# License at
#
#                https://developer.cisco.com/docs/licenses
#
# All use of the material herein must be in accordance with the terms of
# the License. All rights not expressly granted by the License are
# reserved. Unless required by applicable law or agreed to separately in
# writing, software distributed under the License is distributed on an "AS
# IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express
# or implied.

"""Reads YAML (one or more documents) on stdin, prints them as a JSON list. Uses PyYAML safe_load (YAML 1.1 rules)."""
import json
import sys

import yaml

docs = list(yaml.safe_load_all(sys.stdin.read()))
print(json.dumps(docs))

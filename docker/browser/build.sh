#!/bin/sh
set -eu
docker build -t aegis-browser:latest -f docker/browser/Dockerfile .

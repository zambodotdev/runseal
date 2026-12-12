#!/bin/bash
# Shell builtins only: the sealed guest's /etc is scrubbed, so
# /etc/alternatives symlinks like awk do not resolve inside it.
s=0
while read n; do s=$((s+n)); done < /app/numbers.txt
echo $s > /app/answer.txt

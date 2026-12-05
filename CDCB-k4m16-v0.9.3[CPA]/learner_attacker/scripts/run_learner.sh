#!/bin/bash
# build and run the learner-distinguisher experiment (STEP=1 first)
set -e
REL="/mnt/c/Users/Administrator/Documents/deepseek-harness/default-workspace/cdcb_work_1014/release_v0.9.3_cpa"
WORK="/mnt/c/Users/Administrator/Documents/deepseek-harness/default-workspace/cdcb_paper_v9/05_实验/learner_attacker"
cd "$WORK"

python3 -c "import numpy" 2>/dev/null || python3 -m pip install --quiet numpy

echo "--- compile (STEP=1) ---"
gcc -O2 -DCDCB_CPA_CB_STEP_NIB=1 -I"$REL" -I"$REL/crypto-algorithms" \
  gen_cpa_samples.c "$REL/cdcb_k4m16_cpa.c" "$REL/cdcb_k4m16.c" \
  "$REL/crypto-algorithms/sha256.c" -o gen_cpa 2>&1 | head -20

echo "--- generate samples ---"
./gen_cpa -p normal -n 6000 -o samples_step1.tsv
head -2 samples_step1.tsv | cut -c1-40

echo "--- run learners ---"
python3 learner_distinguisher.py samples_step1.tsv

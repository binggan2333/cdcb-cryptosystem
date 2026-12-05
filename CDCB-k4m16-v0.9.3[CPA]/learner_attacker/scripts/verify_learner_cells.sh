#!/bin/bash
# verify the anomalous cells (STEP 4/8/16) with 3 data instances x 3 seeds
set -e
REL="/mnt/c/Users/Administrator/Documents/deepseek-harness/default-workspace/cdcb_work_1014/release_v0.9.3_cpa"
WORK="/mnt/c/Users/Administrator/Documents/deepseek-harness/default-workspace/cdcb_paper_v9/05_实验/learner_attacker"
cd "$WORK"

echo "step,ptype,inst,seed,LLR,LR,MLP"
for step in 4 8 16; do
  gcc -O2 -DCDCB_CPA_CB_STEP_NIB=$step -I"$REL" -I"$REL/crypto-algorithms" \
    gen_cpa_samples.c "$REL/cdcb_k4m16_cpa.c" "$REL/cdcb_k4m16.c" \
    "$REL/crypto-algorithms/sha256.c" -o gen_cpa 2>/dev/null
  for ptype in normal extreme; do
    for inst in 1 2 3; do
      ./gen_cpa -p $ptype -n 6000 -o samples.tsv 2>/dev/null
      for seed in 0 1 2; do
        OUT=$(python3 learner_distinguisher.py samples.tsv --seed $seed | grep '^mean')
        LLR=$(echo "$OUT" | awk '{print $3}')
        LR=$(echo "$OUT" | awk '{print $4}')
        MLP=$(echo "$OUT" | awk '{print $5}')
        echo "$step,$ptype,$inst,$seed,$LLR,$LR,$MLP"
      done
    done
  done
done

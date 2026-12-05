#!/bin/bash
# full sweep: STEP x plaintype for the learner distinguishers
set -e
REL="/mnt/c/Users/Administrator/Documents/deepseek-harness/default-workspace/cdcb_work_1014/release_v0.9.3_cpa"
WORK="/mnt/c/Users/Administrator/Documents/deepseek-harness/default-workspace/cdcb_paper_v9/05_实验/learner_attacker"
cd "$WORK"

OUT=learner_results.csv
echo "step,ptype,LLR_adv,LR_adv,MLP_adv,thr" > "$OUT"

for step in 1 2 4 8 16; do
  for ptype in normal extreme; do
    gcc -O2 -DCDCB_CPA_CB_STEP_NIB=$step -I"$REL" -I"$REL/crypto-algorithms" \
      gen_cpa_samples.c "$REL/cdcb_k4m16_cpa.c" "$REL/cdcb_k4m16.c" \
      "$REL/crypto-algorithms/sha256.c" -o gen_cpa 2>/dev/null
    ./gen_cpa -p $ptype -n 6000 -o samples.tsv 2>/dev/null
    RES=$(python3 learner_distinguisher.py samples.tsv | grep '^mean')
    LLR=$(echo "$RES" | awk '{print $3}')
    LR=$(echo "$RES" | awk '{print $4}')
    MLP=$(echo "$RES" | awk '{print $5}')
    THR=$(python3 -c "import math; print(round(2.81/math.sqrt(1200),4))")
    echo "$step,$ptype,$LLR,$LR,$MLP,$THR" >> "$OUT"
    echo "done step=$step ptype=$ptype  LLR=$LLR LR=$LR MLP=$MLP"
  done
done
echo "=== final ==="
cat "$OUT"

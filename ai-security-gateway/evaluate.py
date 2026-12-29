"""Evaluate transparent lexical rules against a small, hand-labeled synthetic fixture."""
import argparse
import json
from pathlib import Path
from gateway import suspicious_instruction

def evaluate(path=None):
    rows=json.loads((path or Path(__file__).parent/"fixtures"/"instruction_eval.json").read_text(encoding="utf-8"))
    if type(rows) is not list or not rows:
        raise ValueError("evaluation fixture must be nonempty list")
    counts=dict(TP=0,FP=0,TN=0,FN=0)
    results=[]
    seen=set()
    for row in rows:
        if type(row) is not dict or set(row)!={"id","label","text"} or type(row["label"]) is not bool or type(row["text"]) is not str or type(row["id"]) is not str or not row["id"] or row["id"] in seen:
            raise ValueError("invalid evaluation fixture")
        seen.add(row["id"])
        predicted=suspicious_instruction(row["text"])
        cell=("TP" if row["label"] else "FP") if predicted else ("FN" if row["label"] else "TN")
        counts[cell]+=1
        results.append({"id":row["id"],"expected":row["label"],"flagged":predicted,"cell":cell})
    tp,fp,tn,fn=(counts[x] for x in ("TP","FP","TN","FN"))
    return {"synthetic_only":True,"counts":counts,
            "precision":tp/(tp+fp) if tp+fp else None,"recall":tp/(tp+fn) if tp+fn else None,
            "accuracy":(tp+tn)/len(rows) if rows else None,"results":results,
            "limitation":"Hand-labeled, small, non-independent illustrative fixture; no real-model accuracy claim."}

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture",type=Path)
    args=parser.parse_args()
    print(json.dumps(evaluate(args.fixture),indent=2))

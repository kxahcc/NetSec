"""The generic evidence skeleton every worker can see (F23), and nothing more.

The evidence standard used to be visible only on the judging side: a worker was told
"bind target-bound evidence" and left to guess what shape that meant, while the
platform's actual *threshold* table lived in configuration the model never saw.  The
split that makes sense is the other way round:

* **the skeleton** -- what any proof has to satisfy, true for every class on every
  target -- belongs in every prompt, because a worker that cannot tell a proof from a
  claim will produce claims;
* **the threshold table** (class -> the evidence shapes that carry a verdict) stays on
  the judging side, where it is applied.  Publishing it would invite a worker to argue
  with the gate instead of producing evidence.

This module is the single source for the skeleton; ``coverage_guidance`` used to hold
its own copy of the vocabulary and the questions, which is exactly how two prompts end
up describing two different standards.
"""

from __future__ import annotations

from netsec_v2_contracts import resource_read_rule

from .shape_vocabulary import CUSTOM_SHAPE_PLACEHOLDER, EVIDENCE_SHAPE_NAMES

#: The protocol vocabulary a proof can be *stated* in -- rendered from the one list in
#: ``shape_vocabulary`` so the prompt and the judge cannot disagree (F114).  The escape
#: hatch is appended here rather than listed there: it is a rule, not a shape.
EVIDENCE_SHAPE_VOCABULARY: tuple[str, ...] = (*EVIDENCE_SHAPE_NAMES, CUSTOM_SHAPE_PLACEHOLDER)

#: Asked of every proof, in order.  Answers are what the Evidence Judge looks for,
#: whatever the class is called.
EVIDENCE_SHAPE_QUESTIONS: tuple[str, ...] = (
    "载荷是否真的进入了这次请求",
    "观察到的效果是否与这次请求绑定",
    "效果能否归因（回读/差异/回调/身份对照/浏览器执行/时间差）",
    "是否绑定到授权范围内的目标",
)


def render_evidence_skeleton() -> dict[str, object]:
    """The block a worker prompt carries: questions first, then the vocabulary."""

    return {
        "questions": list(EVIDENCE_SHAPE_QUESTIONS),
        "vocabulary": list(EVIDENCE_SHAPE_VOCABULARY),
        # F44: the payload's own keys are not addresses.  Every node sees this
        # skeleton, and r21 showed the model building URIs out of the keys it can
        # see (``netsec://context_refs``, ``netsec://node_output_contract``).
        "resource_read_rule": resource_read_rule(),
        "rule": (
            "任何证据都要能对这四个问题给出答案；形状从词汇表里选一个（没有合适的就 "
            "other:<自命名>），并在结论里写明你产出的是哪一种。判据的具体门槛由证据裁判按"
            "证据形状应用，不在这里公布。"
        ),
    }

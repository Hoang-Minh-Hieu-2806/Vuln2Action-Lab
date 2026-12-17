Audit date: 2026-12-17. SHA: `73cc7e6fd26a8173082ce1390f9d3850d9853f73`. E0 design only.

# Hardware and resource plan

Observed Windows/Python3.13.2 host: RAM 16,473,868 KiB (~15.7 GiB), free at inspection ~2.09 GiB; C: free ~55.1 GiB; Intel Iris Xe shared/visible graphics ~2 GiB, no NVIDIA GPU observed. This does not establish CUDA capability. Recheck before work. Existing Stage1 weights are ~892MB each; smoke weights ~242MB; presence is not loadability.

Planning ranges, not benchmarks: metadata audit 2-8GiB RAM and minutes-hours; full ~115k CVE/source reconstruction 8-32GiB RAM, 5-30GiB working/source/output, hours and network; T5-base FP32 training ideally 32+GiB RAM and ~16-24GiB VRAM (or changed protocol/offload), 10-40GiB checkpoints/cache, hours-days; inference 4-12GiB RAM, 4-8GiB VRAM, 1-5GiB artifacts, seconds-minutes/batch; Docker lab 4-8GiB free RAM, 2-10GiB image/storage, minutes plus approved image network; 20x3 human review ~10-30 reviewer-hours. Actual costs depend on lengths, batch, device and artifacts. Paper reports A100 but measurement scope is unclear.

Before each expensive operation submit exact command/commit/input hashes, expected duration, peak RAM/VRAM/disk, destinations, output namespace, no-overwrite guard, network needs, risks and cleanup. Pilot only after explicit approval. No resource-heavy operation ran in E0.

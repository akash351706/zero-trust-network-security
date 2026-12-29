# Task 8b rules: E4/E5 timing runs again on an idle machine (written 29 Dec 2026, before the repeat)

Why: in the first recording (results_part27_task8.txt) the machine was busy in many of the 160 timing runs. Load
before the run was above 1.5 in 86 of them, peaks above 12. E6, window and false-alarm runs are not repeated.

Same as task8_prereg.md: the 160 runs (same names, same attack start moments, same order), model, E4 pass mark,
E5 target, detector, capture. Differences, decided before the repeat:
- The VM is restarted before the recording and the laptop is not used while it runs.
- Before each run the script waits until the 1-minute load is 2.0 or lower, at most 120 s. Load, waiting time and the
  three busiest programs at that moment are saved. No run is dropped for its load.
- Recorded once. Both recordings are reported, and the first one is not replaced or deleted.

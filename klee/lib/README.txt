The code is organized as follows. The headers in include/klee use the same
directories.

Expr        - The classes of the expressions, and the arrays and update lists
              that they read from.
ExprUtils   - Code that builds, visits, and simplifies expressions.
Evaluator   - Evaluation of expressions, e.g., with concrete values.
Constraints - The path constraints.
Printer     - Conversion of expressions to text (KQuery and SMT-LIB).
Parser      - The parser of the KQuery language.
Solver      - The constraint solvers.
Module      - The representation of LLVM modules that the interpreter executes.
Memory      - The memory objects and address spaces of a state.
State       - The execution states.
Searcher    - The search strategies, which select the next state to run.
Interpreter - The interpreters.
Stats       - The statistics.
Support     - Basic support code, e.g., timers and integer operations.

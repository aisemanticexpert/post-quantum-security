"""Lab 24 - The napkin sum with honest doubt: how much of what you send will be readable while it still matters?
      python labs/lab24_how_late.py
  Two curves for "a machine exists by year t". The 10 and 15 year points are the ends of the ranges in the expert
  survey (28-49% and 51-70%). The 5 year points and the straight line after year 15 are OUR assumption. Change them.
"""
LOW  = [(0, 0.0), (5, 0.01), (10, 0.28), (15, 0.51), (30, 0.95)]
HIGH = [(0, 0.0), (5, 0.05), (10, 0.49), (15, 0.70), (30, 0.98)]


def by_year(curve, t):
    """Chance that the machine exists t years from now (straight lines between the points)."""
    for (a, pa), (b, pb) in zip(curve, curve[1:]):
        if t <= b: return pa + (pb - pa) * (t - a) / (b - a)
    return curve[-1][1]


def exposed(curve, secret_years, done_in):
    """Of the data sent before the change is finished, the share expected to be opened while still sensitive."""
    if done_in == 0: return 0.0
    return sum(by_year(curve, sent + secret_years) for sent in range(done_in)) / done_in


if __name__ == "__main__":
    data = [("card number", 3), ("sales contract", 7), ("employee file", 10), ("medical report", 30), ("life policy", 60)]
    print("%-16s %6s   %s" % ("", "secret", "chance that a copy made today is opened in time"))
    for name, x in data: print("%-16s %4d y   %3.0f%% to %3.0f%%" % (name, x, 100 * by_year(LOW, x), 100 * by_year(HIGH, x)))
    print("\n1,000 medical reports a day, sent with the old key exchange until the change is finished:")
    for y in (1, 2, 4, 6):
        n = 365_000 * y
        print("  finished in %d years: %9s reports recorded, %9s to %9s expected readable" %
              (y, f"{n:,}", f"{round(n * exposed(LOW, 30, y)):,}", f"{round(n * exposed(HIGH, 30, y)):,}"))
    print("\nthe same for contracts that matter for 7 years:")
    for y in (1, 2, 4, 6):
        n = 365_000 * y
        print("  finished in %d years: %9s expected readable" % (y, f"{round(n * exposed(LOW, 7, y)):,} to {round(n * exposed(HIGH, 7, y)):,}"))

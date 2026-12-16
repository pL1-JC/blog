/**
 * Post: Arbitrage in Sports Betting: Exploiting Odds Discrepancies
 */
window.PL1_POSTS.push({
  slug: "sports-betting-arbitrage-arbing",
  title: "Arbitrage in Sports Betting: Exploiting Odds Discrepancies",
  subtitle: "How cross-bookmaker implied probabilities below 100% turn opposing wagers into a math problem instead of a gamble, plus stake sizing, American odds, and real-world limits.",
  date: "2023-06-05",
  readTime: "5 min read",
  category: "RANDOM",
  mitre: [],
  summary: "A cleaner breakdown of sports betting arbitrage (arb'ing): why single-bookmaker bets always favor the house, how cross-bookmaker discrepancies create guaranteed margins, and why bookies eventually ban you for it.",
  sections: [
    {
      id: "gamblers-dilemma",
      heading: "01. Arbitrage vs. The Classic Gambler's Dilemma",
      blocks: [
        {
          type: "p",
          text: "Arbitrage, often called **arb'ing**, exploits pricing discrepancies across competing sportsbooks on the exact same event. Every bookmaker builds a built-in margin (the vig/overround) into its odds so that the sum of implied probabilities (`1 / decimal_odds`) exceeds 100%. Backing both sides on a single platform guarantees a loss, and picking only one side is plain gambling."
        },
        {
          type: "p",
          text: "For example, if DraftKings prices a tennis match at **1.90** for Player A and **1.75** for Player B, betting $100 on each side costs $200 but returns only $190 or $175. Even with sharper lines like `1.80` / `2.15` (`1/1.80 + 1/2.15 = 102%`) or Bet99 at `1.68` / `2.30` (`103%`), a single book always keeps the edge."
        }
      ]
    },
    {
      id: "cross-book-math",
      heading: "02. Cross-Bookmaker Math & Stake Sizing",
      blocks: [
        {
          type: "p",
          text: "When two bookmakers disagree enough on the favorite and underdog, taking the best price on each side across **separate** books can push the combined implied probability **below 100%**, locking in a risk-free return regardless of who wins."
        },
        {
          type: "table",
          headers: ["Bookmaker", "Player A Odds", "Player B Odds", "Single-Book Implied Prob."],
          rows: [
            ["DraftKings", "**1.80** (best)", "2.15", "`1/1.80 + 1/2.15 = 102.07%` (loss)"],
            ["Bet99", "1.68", "**2.30** (best)", "`1/1.68 + 1/2.30 = 103.00%` (loss)"],
            [
              "Cross-Book Arb",
              "**1.80 (DraftKings)**",
              "**2.30 (Bet99)**",
              "`1/1.80 + 1/2.30 = 99.03%` (profit)"
            ]
          ]
        },
        {
          type: "p",
          text: "To size each wager, divide your target payout (say **$500**) by each leg's decimal odds: `$500 / 1.80 = $277.78` on Player A (DraftKings) and `$500 / 2.30 = $217.39` on Player B (Bet99). Total stake is **$495.17**, and either outcome pays **$500**, for a guaranteed ~$4.83 (~1%) return."
        },
        {
          type: "code",
          language: "python",
          title: "arb_calculator.py",
          code: `def evaluate_two_way_arb(odds_a: float, odds_b: float, target_payout: float = 500.0) -> dict:
    implied = (1.0 / odds_a) + (1.0 / odds_b)
    stake_a = round(target_payout / odds_a, 2)
    stake_b = round(target_payout / odds_b, 2)
    total_stake = round(stake_a + stake_b, 2)
    profit = round(target_payout - total_stake, 2)

    return {
        "implied_prob_pct": round(implied * 100, 2),
        "is_arb": implied < 1.0,
        "stake_a": stake_a,
        "stake_b": stake_b,
        "total_stake": total_stake,
        "guaranteed_profit": profit,
    }

if __name__ == "__main__":
    print(evaluate_two_way_arb(1.80, 2.30, 500.0))`
        }
      ]
    },
    {
      id: "american-odds-scanning",
      heading: "03. Reading American Odds & Finding Discrepancies",
      blocks: [
        {
          type: "p",
          text: "Many North American sportsbooks display American moneyline odds instead of decimal odds: **`-125`** means you risk **$125** to profit **$100** (`$225` total return, or `1.80` decimal), while **`+130`** means a **$100** stake profits **$130** (`$230` total return, or `2.30` decimal)."
        },
        {
          type: "p",
          text: "Because profitable windows vanish in seconds as lines move, finding live discrepancies requires either writing your own odds-scraping bot across bookmaker feeds or paying for a real-time odds comparison platform."
        }
      ]
    },
    {
      id: "caveats-warnings",
      heading: "04. Reminders/Warnings",
      blocks: [
        {
          type: "callout",
          variant: "warning",
          label: "REMINDERS / WARNINGS",
          items: [
            "Don't gamble.",
            "Some bookmakers will limit the amout you can bet, which can mess up your hedged bet or profit.",
            "You will eventually get banned by the casinos."
          ]
        }
      ]
    }
  ]
});

/**
 * Post: Arbitrage in sports betting
 */
window.PL1_POSTS.push({
  slug: "sports-betting-arbitrage-arbing",
  title: "Arbitrage in sports betting",
  subtitle: "Why betting on one bookmaker is a guaranteed way to fund a casino, and how cross-bookmaker odds discrepancies turn opposing wagers into a math problem instead of a gamble.",
  date: "2023-06-05",
  readTime: "5 min read",
  category: "RANDOM",
  mitre: [],
  summary: "A cleaner version of my old arb-ing notes: classic gambler's dilemma, why gambling = smoll brain, why arbitrage = big brain, how to size stakes, and why casinos will eventually ban you for it.",
  sections: [
    {
      id: "gamblers-dilemma",
      heading: "01. Understanding the classic gambler's dilemma",
      blocks: [
        {
          type: "p",
          text: "Arbitrage, often called **arb'ing**, is a way to exploit pricing inconsistencies across different sportsbooks on the exact same event. When the combined implied probabilities (`1 / decimal_odds`) across two bookmakers drop **below 100%**, you can bet on both sides and lock in a profit no matter who wins."
        },
        {
          type: "p",
          text: "Every bookmaker prices events with its own margin baked in, which means placing opposing bets on a **single** platform guarantees a loss. Take a tennis match on DraftKings where **Player A** is at `1.90` ($1.90 back on a $1 bet) and **Player B** is at `1.75` ($1.75 back on a $1 bet). Putting $100 on each side costs you $200 and only pays back $190 or $175."
        }
      ]
    },
    {
      id: "gambling-smoll-brain",
      heading: "02. Gambling = smoll brain",
      blocks: [
        {
          type: "p",
          text: "The whole difference between gambling and arbitrage comes down to comparing odds across **different** bookmakers instead of trusting just one."
        },
        {
          type: "p",
          text: "Say DraftKings puts **Player A** at `1.80` and **Player B** at `2.15`. Add the implied probabilities: `1/1.80 + 1/2.15 = 1.02` (**102%**). Since that is over 100%, betting both sides is a bad idea unless you really enjoy losing money."
        },
        {
          type: "p",
          text: "Meanwhile, Bet99 lists the exact same match at `1.68` for Player A and `2.30` for Player B, which comes out to `1/1.68 + 1/2.30 = 1.03` (**103%**). On either site by itself, betting both outcomes loses money, and picking only one side puts you right back into gambling (remember the title of this section lol)."
        }
      ]
    },
    {
      id: "arbitrage-big-brain",
      heading: "03. Arbitrage = big brain",
      blocks: [
        {
          type: "p",
          text: "Now take those exact same numbers from DraftKings (`1.80` / `2.15`) and Bet99 (`1.68` / `2.30`), and split the bets across both platforms:"
        },
        {
          type: "table",
          headers: ["Bookmaker", "Player A", "Player B", "Implied probability"],
          rows: [
            ["DraftKings", "**1.80** (take this)", "2.15", "`1/1.80 + 1/2.15 = 102.07%` (loss)"],
            ["Bet99", "1.68", "**2.30** (take this)", "`1/1.68 + 1/2.30 = 103.00%` (loss)"],
            ["Cross-book arb", "**1.80 (DraftKings)**", "**2.30 (Bet99)**", "`1/1.80 + 1/2.30 = 99.03%` (profit)"]
          ]
        },
        {
          type: "p",
          text: "Bet on **Player A** on DraftKings and simultaneously bet on **Player B** on Bet99. Now the combined implied probability is `1/1.80 + 1/2.30 = 0.9903` (**99%**), which means there is free margin sitting on the table."
        },
        {
          type: "p",
          text: "Sure, that's cool, but how do you know how much money to bet on each side? Simply base it on the total payout you want back! Say you want the winning ticket to pay **$500**: divide `$500 / 1.80 = $277.78` on Player A (DraftKings), and `$500 / 2.30 = $217.39` on Player B (Bet99)."
        },
        {
          type: "p",
          text: "No matter who wins the match, you staked **$495.17** total and you get **$500** back, locking in about **$4.83** (~1%) guaranteed."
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
      id: "finding-opportunities",
      heading: "04. Finding discrepancies and reading American odds",
      blocks: [
        {
          type: "p",
          text: "To actually catch these discrepancies before lines move, you either have to code your own bot to scrape bookmakers' odds in real time or pay for a platform that already does the comparison for you."
        },
        {
          type: "p",
          text: "Quick note on American odds, since most North American books show numbers like **`-125`** and **`+130`** instead of decimals: **`-125`** means you need to risk **$125** to win **$100** profit (**$225** total back, or `1.80` decimal), while **`+130`** means a **$100** bet earns **$130** profit (**$230** total back, or `2.30` decimal)."
        }
      ]
    },
    {
      id: "reminders-warnings",
      heading: "05. Reminders/warnings",
      blocks: [
        {
          type: "callout",
          variant: "warning",
          label: "",
          items: [
            "Don't gamble.",
            "Some bookmakers will limit the amout you can bet, which can mess up your hedged bet or profit.",
            "You will eventually get banned by the casinos."
          ]
        },
        {
          type: "p",
          text: "Happy money making hehe."
        }
      ]
    }
  ]
});

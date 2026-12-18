window.PL1_POSTS.push({
  slug: "sports-betting-arbitrage-arbing",
  title: "Arbitrage in sports betting",
  subtitle: "Why betting on one bookmaker just pays the casino, and how comparing odds across books turns it into basic math.",
  date: "2023-06-05",
  readTime: "5 min read",
  category: "RANDOM",
  mitre: [],
  summary: "A cleaner version of my old arb-ing notes: classic gambler's dilemma, why gambling = smoll brain, why arbitrage = big brain, how to size stakes, and why casinos will eventually ban you for it.",
  sections: [
    {
      id: "gamblers-dilemma",
      heading: "The classic gambler's dilemma",
      blocks: [
        {
          type: "p",
          text: "Arbitrage, often called **arb'ing**, is taking advantage of pricing differences across sportsbooks on the exact same match. Whenever the combined implied probabilities (`1 / decimal_odds`) across two bookmakers drop **below 100%**, you can bet both sides and lock in a profit no matter who wins."
        },
        {
          type: "p",
          text: "Every bookmaker bakes its own margin into the odds, so betting both sides on a **single** site is a guaranteed loss. Take a tennis match on DraftKings where **Player A** is at `1.90` ($1.90 back on a $1 bet) and **Player B** is at `1.75` ($1.75 back on a $1 bet). Putting $100 on each side costs $200 and only pays back $190 or $175."
        }
      ]
    },
    {
      id: "gambling-smoll-brain",
      heading: "Gambling = smoll brain",
      blocks: [
        {
          type: "p",
          text: "The whole difference between gambling and arbitrage is comparing odds across **different** bookmakers instead of sticking to one."
        },
        {
          type: "p",
          text: "Say DraftKings puts **Player A** at `1.80` and **Player B** at `2.15`. Add the implied probabilities: `1/1.80 + 1/2.15 = 1.02` (**102%**). Since that is over 100%, betting both sides is a bad idea unless you really enjoy losing money."
        },
        {
          type: "p",
          text: "Meanwhile, Bet99 has the exact same match at `1.68` for Player A and `2.30` for Player B, which comes out to `1/1.68 + 1/2.30 = 1.03` (**103%**). On either site by itself, betting both outcomes loses money, and picking only one side puts you right back into gambling (remember the title of this section lol)."
        }
      ]
    },
    {
      id: "arbitrage-big-brain",
      heading: "Arbitrage = big brain",
      blocks: [
        {
          type: "p",
          text: "Now take those exact same numbers from DraftKings (`1.80` / `2.15`) and Bet99 (`1.68` / `2.30`), and split the bets across both books:"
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
          title: "arb_math.py",
          code: `odds_a, odds_b, payout = 1.80, 2.30, 500
stake_a = round(payout / odds_a, 2)
stake_b = round(payout / odds_b, 2)
total = round(stake_a + stake_b, 2)
print(f"stake A: {stake_a}, stake B: {stake_b}, profit: {round(payout - total, 2)}")`
        }
      ]
    },
    {
      id: "finding-opportunities",
      heading: "Finding opportunities and American odds",
      blocks: [
        {
          type: "p",
          text: "To actually catch these discrepancies before the lines move, you either have to write your own script to scrape odds across books or pay for an odds-comparison tool."
        },
        {
          type: "p",
          text: "Quick note on American odds, since most North American books show numbers like **`-125`** and **`+130`** instead of decimals: **`-125`** means you risk **$125** to win **$100** profit (**$225** total back, or `1.80` decimal), while **`+130`** means a **$100** bet earns **$130** profit (**$230** total back, or `2.30` decimal)."
        }
      ]
    },
    {
      id: "reminders-warnings",
      heading: "Reminders / warnings",
      blocks: [
        {
          type: "callout",
          variant: "warning",
          label: "",
          items: [
            "Don't gamble.",
            "Some bookmakers will limit the amount you can bet, which can mess up your hedged bet or profit.",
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

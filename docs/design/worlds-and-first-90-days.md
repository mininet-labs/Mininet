# Worlds, and the first 90 days

**Status:** proposal, following Founder direction in chat (D-0793). Not adopted
governance. The rules exist as one tested module that no application uses yet.
Unaudited.

## What a world is

A world is a community people can walk into, be quiet in, and always leave. The
module is `crates/mini-social/src/worlds.rs`: rules only, with no money, network,
storage format or screen. It sits next to the existing public `Community` card.
A world with an open or knocking door may be advertised as such a card. An
invited or hidden world may not.

| Rule | How it works |
|---|---|
| Door | **Open**: walk in. **Knock**: ask, a member lets you in. **Invited**: a member invited you. **Hidden**: as invited, and strangers are told there is nothing here. |
| Names | Each person has a separate name per world, derived with the existing pairwise pseudonym. The name alone does not show that two names belong to one person. |
| Knocking | One short message waits per name, at most 64 per world. Nobody is told that they were read or turned down. |
| Contact | Both sides must offer. One side is enough to end it. |
| Quiet | You stay a member and are shown no new contact offers. Others cannot see that you are quiet. |
| Leave | Always works, at once. No rule or vote can refuse it. You get your own records back. |
| Inviting | Two per quarter, from 90 days after joining. If someone you brought in is removed within 180 days, you bring in nobody for 180 days. Accepting a knock counts as bringing someone in, at most ten per quarter; founders may do it from the start, everyone else from 90 days after joining. |
| Deciding | One equal vote per name. A decision needs more yes than no among those who voted, **and** the same in more than half of the branches that have at least five members. |

### Where the decision rule ends

One thousand fake names in one of five branches do not carry a decision; that is
a test. Fakes spread over most branches do carry one, and that is a test too, so
nobody claims more for the rule. With only one branch of five or more it is an
ordinary majority. There is no minimum turnout, so one voter can carry a quiet
branch. A name is not a proven person: Sybil resistance is unsolved
(`docs/INVARIANTS.md`), and the rule only makes a crowd in one place useless.

### Not built

Screens, storage, synchronisation and signature checks around the module. It
trusts its caller to have checked who is asking. Different names also do not hide
a person who writes the same way, or tells others.

## The first 90 days

1. **Repair before adding.** Fix the faults found in the review: the decoy
   choice, the unsteady trust score, delivery that shows an IP address, and the
   Tails check. No new crates for 90 days.
2. **Prove it on real machines.** A full build and test run on the pinned
   toolchain, a real Tails run, and answers to the open questions below.
3. **Connect worlds** to identity, storage and one screen.
4. **Pilot**, only once 1 to 3 hold.

### The pilot

- A **youth movement, adults only for now: 18 or older**.
- **One university city, five groups that already exist, about 100 adults, three
  months.**
- **No real money.** No token, no promise of a later one.
- **No reward for recruiting**, of any kind.

In world terms: one world with five branches of about twenty. The people are
entered at the start, so nobody needs an invitation. Because inviting starts
after 90 days, the pilot is over before anyone can invite, and later arrivals
come by knocking, let in by the people entered at the start.

The software cannot check anyone's age and must not claim to. The groups know
their own members, so each group confirms adulthood itself. Including minors
later would need its own legal and child-safety review first.

Before anyone joins, they are told in plain words: this is an unaudited test, it
is not anonymous, what other members see can be copied, and leaving is always
possible. What the pilot should answer: do people come back without being paid to,
does anyone get stuck when leaving, are knocks answered, and do small branches
feel heard. It should stop if someone is put at risk by what the software showed
about them, or if people are recruited with promises of money.

## The equal share: a comparison, not a plan

`cargo run -p mini-econ-sim -- share` compares the adopted 2% of supply per year
with a proposed 1% per month over 20 years. The proposal is above D-0074's 3%
total ceiling, so it would need the formal amendment process.

The useful result is a simple identity: the share, as a part of all trade inside
the network, is **the yearly rate divided by how often money changes hands per
year**. If people spend half of what they hold each month (six times a year), the
current share is about 0.35% of trade and the proposed one about 2%.

| After 20 years, people spending half per month | 2% per year | 1% per month |
|---|---|---|
| Share, as part of trade | 0.35% | 1.99% |
| Hoarders who held 10% at the start now hold | 5.5% | 0.75% |
| Supply held by fakes, if one claim in eleven is fake | 2.7% | 7.8% |
| Supply held by fakes, if half of all claims are fake | 15.0% | 42.7% |

So a larger share mostly moves money from those who hoard it, and it pays fakes
more. By itself neither rate lifts anyone out of poverty: that depends on how much
people actually trade with each other. The model has no prices, no behaviour and
no vesting.

## Open questions for the Founder

1. **Waiting time before a vote counts.** `HumanRecord::status` has a rule that
   evidence must be 30 days old and come from two kinds of source. The standing
   that ballots use (`PersonhoodPolicy::standing`, through `mini-standing`) has
   neither. It was looked at and deliberately not changed here:
   - The only date available is the one both parties wrote into the vouch
     themselves. Only dates in the future are refused, so two people who
     cooperate can write an old date, and the wait would stop only honest people.
     A real wait needs a date this device recorded itself, which is a change to
     the storage format.
   - A 30-day wait would leave a new group with nobody but its chosen anchors
     able to vote for the first month.
   - The second rule cannot be met at all: `mini-standing` collects no
     physical-presence evidence, so requiring it would leave nobody with full
     standing except the anchors.

   To decide: (a) should there be a wait, and how long; (b) counted from when this
   device first saw the evidence, accepting that devices then differ; (c) what
   applies to a group in its first weeks; (d) is the two-sources rule dropped for
   ballots until presence evidence exists?
2. **Decoy curve.** The auditor must confirm the unit of the OSPEAD curve, and
   what should replace the even spread over old outputs.
3. **World numbers.** The limits in the table are first values. Is a minimum
   turnout wanted?
4. **Other direct connections.** The desktop's own peer sync
   (`mini-desktop/src/peer_link.rs`) also connects directly to an address the
   owner types in. It was not changed.

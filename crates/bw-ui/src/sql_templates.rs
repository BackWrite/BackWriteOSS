// SPDX-License-Identifier: Apache-2.0

//! PopSQL SQL Templates loaded from <https://popsql.com/sql-templates>.

//! Each entry contains the original SQL block and its source article.

#[derive(Clone, Copy, PartialEq)]
pub struct SqlTemplate {
    pub id: &'static str,
    pub category: &'static str,
    pub article: &'static str,
    pub heading: &'static str,
    pub name: &'static str,
    pub sql: &'static str,
    pub source_url: &'static str,
}

pub const POPSQL_CATEGORIES: [(&str, &str); 6] = [
    ("product", "Product"),
    ("engineering", "Engineering"),
    ("support", "Support"),
    ("sales", "Sales"),
    ("marketing", "Marketing"),
    ("analytics", "Analytics"),
];

pub fn category_label(category: &str) -> &'static str {
    match category {
        "product" => "Product",
        "engineering" => "Engineering",
        "support" => "Support",
        "sales" => "Sales",
        "marketing" => "Marketing",
        "analytics" => "Analytics",
        _ => "Other",
    }
}

pub const POPSQL_TEMPLATES: &[SqlTemplate] = &[
    SqlTemplate {
        id: "popsql-01",
        category: "product",
        article: r####"Monitoring a Feature Launch with SQL"####,
        heading: r####"Is anybody using the feature?"####,
        name: r####"Monitoring a Feature Launch with SQL — Is anybody using the feature?"####,
        sql: r####"select
  date_trunc('day',time) as day -- or week, month
  count(*)
from events
where time > '2020-03-28' and time < '2020-05-15' --launch date
  and name = '{{feature}}'
group by 1
order by 1;"####,
        source_url: "https://popsql.com/sql-templates/product/monitoring-a-feature-launch-with-sql",
    },
    SqlTemplate {
        id: "popsql-02",
        category: "product",
        article: r####"Monitoring a Feature Launch with SQL"####,
        heading: r####"Who is using it?"####,
        name: r####"Monitoring a Feature Launch with SQL — Who is using it?"####,
        sql: r####"select
  distinct
  e.time,
  u.id as user_id,
  concat(u.first_name, ' ', u.last_name) as user_name,
  u.email,
  u.created_at as user_created_at
from events e
inner join users u on u.id = e.user_id
where e.time >= '2020-03-28' --launch date
  and e.name = '{{feature}}'
order by e.time desc
limit 100;"####,
        source_url: "https://popsql.com/sql-templates/product/monitoring-a-feature-launch-with-sql",
    },
    SqlTemplate {
        id: "popsql-03",
        category: "product",
        article: r####"Monitoring a Feature Launch with SQL"####,
        heading: r####"How much are they using it?"####,
        name: r####"Monitoring a Feature Launch with SQL — How much are they using it?"####,
        sql: r####"select
  user_id,
  COUNT(1)
from events
where name = '{{feature}}'
group by 1
order by 2 desc
limit 10;"####,
        source_url: "https://popsql.com/sql-templates/product/monitoring-a-feature-launch-with-sql",
    },
    SqlTemplate {
        id: "popsql-04",
        category: "product",
        article: r####"Monitoring a Feature Launch with SQL"####,
        heading: r####"How much are they using it?"####,
        name: r####"Monitoring a Feature Launch with SQL — How much are they using it? #2"####,
        sql: r####"select
  user_id,
  COUNT(1)
from events
where name = '{{feature}}'
group by 1
order by 2 asc
limit 10;"####,
        source_url: "https://popsql.com/sql-templates/product/monitoring-a-feature-launch-with-sql",
    },
    SqlTemplate {
        id: "popsql-05",
        category: "product",
        article: r####"Monitoring a Feature Launch with SQL"####,
        heading: r####"How much are they using it?"####,
        name: r####"Monitoring a Feature Launch with SQL — How much are they using it? #3"####,
        sql: r####"with event_data as (
  select
    user_id as user_id,
    min(time) as first_time,
    max(time) as last_time,
    round(((extract(epoch from max(time)) - extract(epoch from min(time))) / 86400)::decimal, 1) as days_elapsed,
    count(1)
  from events
  where name = '{{feature}}'
  group by 1
)

select
  *,
  ROUND((count / days_elapsed),1) as avg_use_per_day
from event_data
where count > 0 -- to prevent dividing by 0
  and days_elapsed > 0 -- to prevent dividing by 0
order by 6 desc -- sort by avg_use_per_day;"####,
        source_url: "https://popsql.com/sql-templates/product/monitoring-a-feature-launch-with-sql",
    },
    SqlTemplate {
        id: "popsql-06",
        category: "product",
        article: r####"Monitoring a Feature Launch with SQL"####,
        heading: r####"How exactly are they using it?"####,
        name: r####"Monitoring a Feature Launch with SQL — How exactly are they using it?"####,
        sql: r####"select
  time,
  name,
  user_id
from events
where user_id = {{user_id}}
order by time desc;"####,
        source_url: "https://popsql.com/sql-templates/product/monitoring-a-feature-launch-with-sql",
    },
    SqlTemplate {
        id: "popsql-07",
        category: "product",
        article: r####"Monitoring a Feature Launch with SQL"####,
        heading: r####"How does use compare to similar features?"####,
        name: r####"Monitoring a Feature Launch with SQL — How does use compare to similar features?"####,
        sql: r####"select
  date_trunc('week',time),  -- or day, month, etc
  name,
  count(1)
from events
where name in ('Add Image','Delete Image','Auto-Organize Canvas','New Canvas','Share Canvas') -- here we select a few relevant features
group by 1,2;"####,
        source_url: "https://popsql.com/sql-templates/product/monitoring-a-feature-launch-with-sql",
    },
    SqlTemplate {
        id: "popsql-08",
        category: "product",
        article: r####"Monitoring a Feature Launch with SQL"####,
        heading: r####"Has anything gone wrong?"####,
        name: r####"Monitoring a Feature Launch with SQL — Has anything gone wrong?"####,
        sql: r####"select
  date_trunc(day,created_at) as day,
  count(*)
from tickets
group by 1
order by 1;"####,
        source_url: "https://popsql.com/sql-templates/product/monitoring-a-feature-launch-with-sql",
    },
    SqlTemplate {
        id: "popsql-09",
        category: "product",
        article: r####"Auditing a Customer's Usage of Your Product"####,
        heading: r####"SQL you can copy / paste"####,
        name: r####"Auditing a Customer's Usage of Your Product — SQL you can copy / paste"####,
        sql: r####"select
 team_id,
 count(1) as action_count,
 count(distinct user_id) as user_count,
 -- see how many actions were taken in your product by how many team members

 min(time) as first_event,
 max(time) as last_event,
 round(((extract(epoch from max(time)::timestamp) - extract(epoch from min(time)::timestamp)) / 86400.00)::numeric,4) as days_between_first_last_events,
 -- did they briefly use your product and disappear? or did usage span many days?

 count(1) filter(where name = 'Add Image') as add_image,
 count(1) filter(where name = 'Delete Image') as delete_image,
 count(1) filter(where name = 'Auto-Organize Canvas') as auto_organize_canvas,
 count(1) filter(where name = 'New Canvas') as new_canvas,
 count(1) filter(where name = 'Share Canvas') as share_canvas
 -- did they thoroughly explore your product? add event_names for any feature that matters

from events
where time between '{{start_date}}' and '{{end_date}}'
 and team_id = {{team_id}}
group by 1;"####,
        source_url: "https://popsql.com/sql-templates/product/how-has-customer-used-your-product",
    },
    SqlTemplate {
        id: "popsql-10",
        category: "product",
        article: r####"Auditing a Customer's Usage of Your Product"####,
        heading: r####"Bonus Content"####,
        name: r####"Auditing a Customer's Usage of Your Product — Bonus Content"####,
        sql: r####"select ... -- hidden to simplify query
from events
where time between '{{start_date}}' and '{{end_date}}'
 and team_id = {{team_id}}
group by 1

UNION ALL

select ... -- hidden to simplify query
from events
where time between '{{start_date}}' and '{{end_date}}'
 and team_id = {{team_id_2}}
group by 1;"####,
        source_url: "https://popsql.com/sql-templates/product/how-has-customer-used-your-product",
    },
    SqlTemplate {
        id: "popsql-11",
        category: "product",
        article: r####"Ranking the Most Used Features in Your Product"####,
        heading: r####"SQL you can copy / paste"####,
        name: r####"Ranking the Most Used Features in Your Product — SQL you can copy / paste"####,
        sql: r####"select
 date_trunc('week',time),  -- or day, month, etc
 name,
 count(1)
from events
where name in ('Add Image','Delete Image','Auto-Organize Canvas','New Canvas','Share Canvas') -- here we select a few relevant features
group by 1,2;"####,
        source_url: "https://popsql.com/sql-templates/product/product-most-used-features",
    },
    SqlTemplate {
        id: "popsql-12",
        category: "product",
        article: r####"Finding Your Product's Most Engaged Users"####,
        heading: r####"SQL you can copy / paste"####,
        name: r####"Finding Your Product's Most Engaged Users — SQL you can copy / paste"####,
        sql: r####"-- PART 1: data prep on each user's events to find time since their last event, if the next event constitutes a new session and is on a new day than the previous
with data as (
  select
    user_id,
    time,
    round(((extract(epoch from time) - extract(epoch from lag(time) over (partition by user_id order by time asc))) / 60)::decimal, 1) minutes_since_last_event,
    case
      when coalesce(round(((extract(epoch from time) - extract(epoch from lag(time) over (partition by user_id order by time asc))) / 60)::decimal, 1), 30) >= 30 then 1
      else 0
    end as new_session,
    case
      when date_trunc('day', time) <> date_trunc('day', lag(time) over (partition by user_id order by time asc)) then 1
      when lag(time) over (partition by user_id order by time asc) is null then 1
      else 0
    end as new_day
  from events
  where date_trunc('day', time) between '{{start_date}}' and '{{end_date}}' -- we recommend a week of data
  order by 2, 1 asc
),

-- PART 2: grouping events into sessions
data2 as (
  select
    user_id,
    time,
    sum(new_session) over (partition by user_id order by time asc) as user_session_number,
    min(time) over (partition by user_id order by time asc) as user_session_start,
    sum(new_day) over (partition by user_id order by time asc) as user_day_number
  from data
),

-- PART 3: defining each session's start and end time
data3 as (
  select
    user_id,
    time,
    user_session_number,
    user_day_number,
    min(time) over (partition by user_id, user_session_number order by time asc) as session_start,
    max(time) over (partition by user_id, user_session_number order by time asc) as session_end
  from data2
),

-- PART 4: calculating session durations
session_durations as (
  select
    user_id,
    users.email,
    user_session_number,
    max(user_day_number) as num_days,
    min(time) as session_start,
    max(session_end) as max_session_end,
    round(((extract(epoch from max(session_end)) - extract(epoch from max(session_start))) / 60)::decimal, 1) as session_duration_in_minutes
  from data3
  inner join users on users.id = user_id
  group by 1,2,3
  order by 5 desc
)

-- PART 5: aggregating session durations and other calculations (hours_per_week, num_days_used_product, hours_per_day, longest_weekly_session_in_minutes)
  select
    session_durations.user_id,
    email,
    round(sum(session_duration_in_minutes) / 60, 1) as hours,
    max(num_days) as num_days_used_product,
    round(round(sum(session_duration_in_minutes) / 60, 1) / max(num_days), 1) as hours_per_day,
    max(session_duration_in_minutes) as longest_session_in_minutes
  from session_durations
  group by 1,2
  having sum(session_duration_in_minutes) > 20
  order by 3 desc;"####,
        source_url: "https://popsql.com/sql-templates/product/finding-your-most-engaged-users",
    },
    SqlTemplate {
        id: "popsql-13",
        category: "engineering",
        article: r####"Filtering Users by Version Number with Regex in SQL"####,
        heading: r####"SQL you can copy / paste"####,
        name: r####"Filtering Users by Version Number with Regex in SQL — SQL you can copy / paste"####,
        sql: r####"select distinct
  id,
  app_version,
from users
where app_version ~* '(0\.9\.1\d)|(0\.10\.)'
;"####,
        source_url: "https://popsql.com/sql-templates/engineering/filtering-users-by-version-number-with-sql-regex",
    },
    SqlTemplate {
        id: "popsql-14",
        category: "engineering",
        article: r####"Filtering Users by Version Number with Regex in SQL"####,
        heading: r####"Additional examples"####,
        name: r####"Filtering Users by Version Number with Regex in SQL — Additional examples"####,
        sql: r####"where e.app_version ~* '(0\.9\.1\d)|(0\.10\.)|(0\.11\.)' -- notice we added |(0\.11\.) to get all 0.11.X versions"####,
        source_url: "https://popsql.com/sql-templates/engineering/filtering-users-by-version-number-with-sql-regex",
    },
    SqlTemplate {
        id: "popsql-15",
        category: "engineering",
        article: r####"Filtering Users by Version Number with Regex in SQL"####,
        heading: r####"Additional examples"####,
        name: r####"Filtering Users by Version Number with Regex in SQL — Additional examples #2"####,
        sql: r####"where e.app_version ~* '(0\.9\.)|(0\.10\.)|(0\.11\.1\d)' -- see how \d gives us all 0.11.1X versions, but no 0.11.2X, etc?"####,
        source_url: "https://popsql.com/sql-templates/engineering/filtering-users-by-version-number-with-sql-regex",
    },
    SqlTemplate {
        id: "popsql-16",
        category: "engineering",
        article: r####"Filtering Users by Platform in SQL"####,
        heading: r####"SQL you can copy / paste"####,
        name: r####"Filtering Users by Platform in SQL — SQL you can copy / paste"####,
        sql: r####"select
  platform,
  user_id
from events
where platform = 'Windows';"####,
        source_url: "https://popsql.com/sql-templates/engineering/filtering-users-by-platform-in-sql",
    },
    SqlTemplate {
        id: "popsql-17",
        category: "engineering",
        article: r####"Filtering Users by Platform in SQL"####,
        heading: r####"SQL you can copy / paste"####,
        name: r####"Filtering Users by Platform in SQL — SQL you can copy / paste #2"####,
        sql: r####"with _events as (
  select
    platform,
    user_id,
    row_number() over (partition by user_id order by time desc)
  from events
  where time >= now() - interval '1 month' -- to reduce runtime of query
)

select
  *
from _events
where row_number = 1
  and platform = 'Windows';"####,
        source_url: "https://popsql.com/sql-templates/engineering/filtering-users-by-platform-in-sql",
    },
    SqlTemplate {
        id: "popsql-18",
        category: "engineering",
        article: r####"Filtering Users by Platform in SQL"####,
        heading: r####"Make your queries flexible"####,
        name: r####"Filtering Users by Platform in SQL — Make your queries flexible"####,
        sql: r####"select
  platform,
  user_id
from events
where platform = '{{platform}}';"####,
        source_url: "https://popsql.com/sql-templates/engineering/filtering-users-by-platform-in-sql",
    },
    SqlTemplate {
        id: "popsql-19",
        category: "marketing",
        article: r####"Calculating Daily Active Users (and digging deeper)"####,
        heading: r####"SQL you can copy / paste"####,
        name: r####"Calculating Daily Active Users (and digging deeper) — SQL you can copy / paste"####,
        sql: r####"select
  date_trunc('day', time),
  count(distinct user_id)
from events
where name = 'Edit Canvas'
   AND time > now() - interval '4 weeks'
group by 1
order by 1;"####,
        source_url: "https://popsql.com/sql-templates/marketing/calculating-daily-active-users-in-sql",
    },
    SqlTemplate {
        id: "popsql-20",
        category: "support",
        article: r####"Analyzing NPS Responses in SQL"####,
        heading: r####"SQL you can copy / paste"####,
        name: r####"Analyzing NPS Responses in SQL — SQL you can copy / paste"####,
        sql: r####"with nps_calcs as (
   select
     count(1) filter (where score >= 9)::float as promoter_ct, -- people who love you
     count(1) filter (where score <= 6)::float as detractor_ct, -- people who hate you
     count(1)::float as all_responses_ct -- all the people (love, hate and neutral. Don't exclude the neutral!)
   from nps_responses
)
select
  ((promoter_ct/all_responses_ct) - (detractor_ct/all_responses_ct)) * 100.00 as NPS
from nps_calcs
;"####,
        source_url: "https://popsql.com/sql-templates/support/analyzing-nps-responses-in-sql",
    },
    SqlTemplate {
        id: "popsql-21",
        category: "support",
        article: r####"Analyzing NPS Responses in SQL"####,
        heading: r####"Why calculate NPS in SQL (vs inside of Delighted, Hotjar, etc)?"####,
        name: r####"Analyzing NPS Responses in SQL — Why calculate NPS in SQL (vs inside of Delighted, Hotjar, etc)?"####,
        sql: r####"with nps_calcs as (
   select
       months_subscribed::integer, -- easy to add! Use any characteristic you care about
       count(1) filter (where score >= 9)::float as promoter_ct,
       count(1) filter (where score <= 6)::float as detractor_ct,
       count(1)::float as all_responses_ct
   from nps_responses
   group by 1
   order by 1
)

select
months_subscribed,
((promoter_ct/all_responses_ct) - (detractor_ct/all_responses_ct)) * 100.00 as NPS
from nps_calcs
order by 1
limit 12 -- just looking at the first year experience
;"####,
        source_url: "https://popsql.com/sql-templates/support/analyzing-nps-responses-in-sql",
    },
    SqlTemplate {
        id: "popsql-22",
        category: "support",
        article: r####"Analyzing NPS Responses in SQL"####,
        heading: r####"Why calculate NPS in SQL (vs inside of Delighted, Hotjar, etc)?"####,
        name: r####"Analyzing NPS Responses in SQL — Why calculate NPS in SQL (vs inside of Delighted, Hotjar, etc)? #2"####,
        sql: r####"with nps_calcs as (
  select
    date_trunc('day', created_at) as period, -- or week, or month, etc
    count(1) filter (where score >= 9)::float as promoter_ct,
    count(1) filter (where score <= 6)::float as detractor_ct,
    count(1)::float as all_responses_ct
  from nps_responses
  group by 1
  order by 1
)

select
  period,
  ((promoter_ct/all_responses_ct) - (detractor_ct/all_responses_ct)) * 100.00 as NPS
from nps_calcs
order by 1;"####,
        source_url: "https://popsql.com/sql-templates/support/analyzing-nps-responses-in-sql",
    },
    SqlTemplate {
        id: "popsql-23",
        category: "support",
        article: r####"Analyzing NPS Responses in SQL"####,
        heading: r####"Pro Tips"####,
        name: r####"Analyzing NPS Responses in SQL — Pro Tips"####,
        sql: r####"select
  count(1) filter (where response = ‘very disappointed’)::float / count(1)::float
from pmf_responses;"####,
        source_url: "https://popsql.com/sql-templates/support/analyzing-nps-responses-in-sql",
    },
    SqlTemplate {
        id: "popsql-24",
        category: "support",
        article: r####"Finding Customers at Risk of Churning"####,
        heading: r####"SQL you can copy / paste"####,
        name: r####"Finding Customers at Risk of Churning — SQL you can copy / paste"####,
        sql: r####"-- DATA PREP
with action_data AS (
  select
    extract('week' from time) as week, -- quick hack to turn week into a numeric so we can use regr_slope() function
    team_id, -- we're looking at team usage
    (count(name) / count(distinct user_id))::numeric as actions_per_user -- we want to see actions per user to normalize
  from events
  where time between '{{start_date}}' and '{{end_date}}' -- your date range, make sure your start_date is a Monday and end_date is a Sunday
  group by 1,2
)

-- FINDING SLOPE OF ALL CUSTOMER USAGE TRENDLINES
select
  team_id,
  count(week) as weeks_considered,
  round(regr_slope(actions_per_user,week)::numeric,2) as slope
from action_data
group by 1
having count(week) >= 5 -- let's say we want at least 5 weeks of data
  and regr_slope"####,
        source_url: "https://popsql.com/sql-templates/support/finding-customers-at-risk-of-churning",
    },
    SqlTemplate {
        id: "popsql-25",
        category: "support",
        article: r####"Finding Customers at Risk of Churning"####,
        heading: r####"Seeing the SQL"####,
        name: r####"Finding Customers at Risk of Churning — Seeing the SQL"####,
        sql: r####"select
    extract('week' from DATE_TRUNC('week',time)) as week,
    (COUNT(name) / COUNT(distinct user_id))::integer as actions_per__user
from events
where team_id = 97003 -- or 77503, 95535, 92982
group by 1;"####,
        source_url: "https://popsql.com/sql-templates/support/finding-customers-at-risk-of-churning",
    },
    SqlTemplate {
        id: "popsql-26",
        category: "support",
        article: r####"Finding Customers at Risk of Churning"####,
        heading: r####"Bonus Content"####,
        name: r####"Finding Customers at Risk of Churning — Bonus Content"####,
        sql: r####"with action_data AS (
 select
  (extract('year' from time)::text || extract('week' from time)::text)::integer as yearweek,
... -- rest of query continues as above"####,
        source_url: "https://popsql.com/sql-templates/support/finding-customers-at-risk-of-churning",
    },
    SqlTemplate {
        id: "popsql-27",
        category: "support",
        article: r####"Detecting Spikes in Issues from Support Tickets"####,
        heading: r####"SQL you can copy / paste"####,
        name: r####"Detecting Spikes in Issues from Support Tickets — SQL you can copy / paste"####,
        sql: r####"with days as (
  select generate_series(
    '2020-04-26 00:00:00', -- start of interval
    '2020-05-23 00:00:00', -- end of interval
    '1 day'::interval -- increment
  ) as day
)

select
  days.day,
  count(1) filter (where tickets.initial_message ~* '(Auto)|(organize)') as ticket_ct -- the keywords you’re searching for, case insensitive
from days
left join tickets on date_trunc('day', tickets.created_at) = days.day
group by 1;"####,
        source_url: "https://popsql.com/sql-templates/support/detecting-spikes-in-issues-from-support-tickets",
    },
    SqlTemplate {
        id: "popsql-28",
        category: "support",
        article: r####"Detecting Spikes in Issues from Support Tickets"####,
        heading: r####"SQL you can copy / paste"####,
        name: r####"Detecting Spikes in Issues from Support Tickets — SQL you can copy / paste #2"####,
        sql: r####"count(1) filter (where LOWER(tickets.initial_message) similar to '%(auto|organize)%') as ticket_ct"####,
        source_url: "https://popsql.com/sql-templates/support/detecting-spikes-in-issues-from-support-tickets",
    },
    SqlTemplate {
        id: "popsql-29",
        category: "sales",
        article: r####"Tagging Sign Up Emails as Work vs Personal"####,
        heading: r####"SQL you can copy / paste"####,
        name: r####"Tagging Sign Up Emails as Work vs Personal — SQL you can copy / paste"####,
        sql: r####"select
 id,
 first_name,
 last_name,
 email,
 case
   when email similar to '%(gmail|yahoo|outlook|hotmail)%' then 'personal' --simplified list
   else 'business'
 end as email_type
from users;"####,
        source_url: "https://popsql.com/sql-templates/sales/tagging-sign-up-emails-as-work-vs-personal",
    },
    SqlTemplate {
        id: "popsql-30",
        category: "sales",
        article: r####"Creating Lead Scores in SQL"####,
        heading: r####"SQL you can copy / paste"####,
        name: r####"Creating Lead Scores in SQL — SQL you can copy / paste"####,
        sql: r####"with lead_score_inputs as (
 select
   id,
   first_name,
   last_name,
   email,

 -- creating score for email (simplified)
   case
     when email similar to '%(gmail|yahoo|outlook|hotmail)%' then -1
     else 0
   end as email_score,

  -- creating score for invited a friend
   case
     when shared_canvas = TRUE then 5 -- sharing a canvas in our demo data
     else 0
   end as shared_canvas_score,

  -- creating score for visited pricing page
   case
     when visited_pricing_page = TRUE then 1
     else 0
   end as pricing_page_score,

  -- creating score for activity count
   case
     when activity_count > 50 TRUE then 1
     else 0
   end as activity_score,
 from fact_users
 where created_at > now() - interval '1 day'
)

select
  (email_score + shared_canvas_score + pricing_page_score + activity_score) as lead_score,
  id,
  first_name,
  last_name,
  email
from lead_score_inputs
order by 1 desc;"####,
        source_url: "https://popsql.com/sql-templates/sales/creating-lead-scores-in-sql",
    },
    SqlTemplate {
        id: "popsql-31",
        category: "marketing",
        article: r####"Running a Funnel Analysis in SQL"####,
        heading: r####"Here's the query"####,
        name: r####"Running a Funnel Analysis in SQL — Here's the query"####,
        sql: r####"-- VISITORS (DEFINES THE GROUP WE FOLLOW THROUGH THE FUNNEL)
with visitors as (
  select
    distinct_id, -- effectively a user_id
    min(time) as min_time -- gets the earliest Visit for each person
  from events
  where name = 'View Landing Page'
  group by 1
  having min(time) between '2020-04-01' and '2020-05-31' -- selects people whose first visit is in this time range
),

-- SIGN-UPS (FROM THE VISITORS ABOVE)
sign_ups as (
  select
    distinct e.distinct_id
  from visitors v -- ensures we only look at the Visitors defined above
  inner join events e on e.distinct_id = v.distinct_id
  where e.name = 'Sign Up' -- an internal event that defines sign-up
),

-- ACTIVATIONS (FROM THE SIGN-UPS ABOVE)
activations as (
  select
    distinct e.distinct_id
  from sign_ups s  -- ensures we only look at the Signups defined above
  inner join events e on e.distinct_id = s.distinct_id
  where e.name = 'New Canvas'
),

-- PURCHASES (FROM THE ACTIVATIONS ABOVE)
purchases as (
  select
    distinct e.distinct_id
  from activations a  -- ensures we only look at the Activations defined above
  inner join events e on e.distinct_id = a.distinct_id
  where e.name = 'Start Subscription'   
)

select 'Visit' as step, COUNT(*) from visitors
  union -- joins the output of queries together (as long as they have the same columns)
select 'Sign Up' as step, COUNT(*) from sign_ups
  union
select 'Activate' as step, COUNT(*) from activations
  union
select 'Purchase' as step, COUNT(*) from purchases
order by count desc -- applies to the whole result set
;"####,
        source_url: "https://popsql.com/sql-templates/marketing/running-a-funnel-analysis",
    },
    SqlTemplate {
        id: "popsql-32",
        category: "marketing",
        article: r####"Running a Funnel Analysis in SQL"####,
        heading: r####"Calculating drop-off at each step"####,
        name: r####"Running a Funnel Analysis in SQL — Calculating drop-off at each step"####,
        sql: r####"-- query is identical to that above. We add a CTE called steps so we can do one further analysis
steps as (
  select 'Visit' as step, COUNT(*) from visitors
    union
   select 'Sign Up' as step, COUNT(*) from sign_ups
    union
  select 'Activate' as step, COUNT(*) from activations
    union
  select 'Purchase' as step, COUNT(*) from purchases
  order by count desc
)
select
  step,
  count,
  lag(count, 1) over (),
from steps;"####,
        source_url: "https://popsql.com/sql-templates/marketing/running-a-funnel-analysis",
    },
    SqlTemplate {
        id: "popsql-33",
        category: "marketing",
        article: r####"Running a Funnel Analysis in SQL"####,
        heading: r####"Calculating drop-off at each step"####,
        name: r####"Running a Funnel Analysis in SQL — Calculating drop-off at each step #2"####,
        sql: r####"-- query is identical to above, just adding one extra line to calculate ∆ between Lag and Count columns of each step
select
  step,
  count,
  lag(count, 1) over (),
  round((1.0 - count::numeric/lag(count, 1) over ()),2) as drop_off
from steps;"####,
        source_url: "https://popsql.com/sql-templates/marketing/running-a-funnel-analysis",
    },
    SqlTemplate {
        id: "popsql-34",
        category: "marketing",
        article: r####"Marketing Attribution in SQL"####,
        heading: r####"SQL you can copy / paste"####,
        name: r####"Marketing Attribution in SQL — SQL you can copy / paste"####,
        sql: r####"with _events as (
 select
   *,
   row_number() over (partition by distinct_id order by time asc)
 from events
 where time >= now() - interval '1 week' -- looking only events from the last week (you likely want to go further)
)

select
  time at time zone 'utc' at time zone 'pst',
  utm_source,
  distinct_id,
-- any other columns you’d like
from _events
where row_number = 1
  and utm_source = 'your_utm_source'
order by 1 desc;"####,
        source_url: "https://popsql.com/sql-templates/marketing/marketing-attribution-in-sql",
    },
    SqlTemplate {
        id: "popsql-35",
        category: "analytics",
        article: r####"Creating Histograms in SQL"####,
        heading: r####"Why histograms?"####,
        name: r####"Creating Histograms in SQL — Why histograms?"####,
        sql: r####"select
  actions_count,
  count(user_id)
from product_actions
group by 1
order by 1;"####,
        source_url: "https://popsql.com/sql-templates/analytics/how-to-create-histograms-in-sql",
    },
    SqlTemplate {
        id: "popsql-36",
        category: "analytics",
        article: r####"Creating Histograms in SQL"####,
        heading: r####"SQL you can copy / paste"####,
        name: r####"Creating Histograms in SQL — SQL you can copy / paste"####,
        sql: r####"select
  floor(actions_count/100.00)*100 as bin_floor, -- we explain why 100 in a sec
  count(user_id) as count
from product_actions
group by 1
order by 1;"####,
        source_url: "https://popsql.com/sql-templates/analytics/how-to-create-histograms-in-sql",
    },
    SqlTemplate {
        id: "popsql-37",
        category: "analytics",
        article: r####"Creating Histograms in SQL"####,
        heading: r####"SQL you can copy / paste"####,
        name: r####"Creating Histograms in SQL — SQL you can copy / paste #2"####,
        sql: r####"with bins as (
  select
    floor(actions_count/100.00)*100 as bin_floor,
    count(user_id) as count
  from product_actions
  group by 1
  order by 1
   -- same query as above, just in a CTE
)

select
  bin_floor,
  bin_floor || ' - ' || (bin_floor + 100) as bin_range,
  count
from bins
order by 1;"####,
        source_url: "https://popsql.com/sql-templates/analytics/how-to-create-histograms-in-sql",
    },
    SqlTemplate {
        id: "popsql-38",
        category: "analytics",
        article: r####"Detecting Skewness in a Dataset in SQL"####,
        heading: r####"SQL you can copy / paste"####,
        name: r####"Detecting Skewness in a Dataset in SQL — SQL you can copy / paste"####,
        sql: r####"select
   min(amount_cents),
   percentile_cont(0.25) within group (order by amount_cents asc) as p25,
   percentile_cont(0.50) within group (order by amount_cents asc) as median,
   avg(amount_cents) as mean,
   percentile_cont(0.75) within group (order by amount_cents asc) as p75,
   max(amount_cents),
   stddev(amount_cents)
from transactions;"####,
        source_url: "https://popsql.com/sql-templates/analytics/detecting-skewness-in-sql",
    },
    SqlTemplate {
        id: "popsql-39",
        category: "analytics",
        article: r####"Detecting Skewness in a Dataset in SQL"####,
        heading: r####"SQL you can copy / paste"####,
        name: r####"Detecting Skewness in a Dataset in SQL — SQL you can copy / paste #2"####,
        sql: r####"with stats as (
   select
     min(amount_cents),
     percentile_cont(0.25) within group (order by amount_cents asc) as p25,
     percentile_cont(0.50) within group (order by amount_cents asc) as median,
     avg(amount_cents) as mean,
     percentile_cont(0.75) within group (order by amount_cents asc) as p75,
     max(amount_cents),
     stddev(amount_cents)
  from transactions
)
select
  (3 * (mean - median))/stddev as pearson_coeff
from stats;"####,
        source_url: "https://popsql.com/sql-templates/analytics/detecting-skewness-in-sql",
    },
    SqlTemplate {
        id: "popsql-40",
        category: "analytics",
        article: r####"Calculating Linear Regression in SQL"####,
        heading: r####"Calculating Correlation in your data"####,
        name: r####"Calculating Linear Regression in SQL — Calculating Correlation in your data"####,
        sql: r####"-- for R2
SELECT
   regr_r2(csat, wait_minutes) as r2_csat_wait_minutes,
   regr_r2(csat, num_messages) as r2_csat_num_messages,
   regr_r2(csat, num_escalations) as r2_csat_num_escalations
   ... --notice how all we're changing is the second parameter
FROM support_tix;"####,
        source_url: "https://popsql.com/sql-templates/analytics/linear-regression-in-sql",
    },
    SqlTemplate {
        id: "popsql-41",
        category: "analytics",
        article: r####"Calculating Linear Regression in SQL"####,
        heading: r####"Seeing the trend in your data"####,
        name: r####"Calculating Linear Regression in SQL — Seeing the trend in your data"####,
        sql: r####"-- for slope
SELECT
   regr_slope(csat, wait_minutes) as slope_csat_wait_minutes,
   regr_slope(csat, num_messages) as slope_csat_num_messages,
   regr_slope(csat, num_escalations) as slope_csat_num_escalations
   ... -- note: just the function name changed from query above
FROM support_tix;"####,
        source_url: "https://popsql.com/sql-templates/analytics/linear-regression-in-sql",
    },
];

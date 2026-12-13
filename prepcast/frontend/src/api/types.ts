export type Role = "accueil" | "cuisine" | "direction";
export type Segment = "hotel" | "restaurant" | "cafe";
export type SignalType = "departure" | "arrival" | "traffic_drop";
export type DishStatus = "go" | "late" | "wait" | "unavailable";

export interface Me {
  id: number;
  email: string;
  role: Role;
  establishment_id: number;
  establishment_name: string;
}

export interface TokenResponse {
  access_token: string;
  token_type: "bearer";
  expires_in: number;
  user: Me;
}

export interface Establishment {
  id: number;
  name: string;
  segment: Segment;
  city: string;
  plan_price_mad: number;
}

export interface Service {
  id: number;
  establishment_id: number;
  name: string;
  open_time: string;
  close_time: string;
}

export interface Dish {
  id: number;
  service_id: number;
  name: string;
  ratio_per_client: number;
  unit_cost_mad: number;
  prep_minutes: number;
  start_stock: number;
  active: boolean;
}

export interface Attendance {
  planned: number;
  served: number;
  remaining: number;
  departures: number;
  arrivals: number;
  traffic_drop_pct: number;
  expected: number;
}

export interface ServiceDay {
  id: number;
  service_id: number;
  date: string;
  expected: number;
  served: number;
  weather: number;
  weekday: number;
  season: number;
  ramadan: boolean;
  group_share: number;
  now: string;
  open_time: string;
  close_time: string;
  minutes_to_close: number;
  demo_clock: boolean;
  replay_running: boolean;
  attendance: Attendance;
}

export type ServiceDayUpdate = Partial<
  Pick<
    ServiceDay,
    "expected" | "served" | "weather" | "weekday" | "season" | "ramadan" | "group_share"
  >
>;

export interface Signal {
  id: number;
  type: SignalType;
  amount: number;
  note: string;
  at: string;
  cancelled_at: string | null;
}

export interface Decision {
  chef_qty: number;
  advised_qty: number;
  decided_at: string;
}

export interface DishForecast {
  dish_id: number;
  name: string;
  prep_minutes: number;
  unit_cost_mad: number;
  stock: number;
  model_available: boolean;
  low: number | null;
  high: number | null;
  level: number | null;
  to_cook: number | null;
  status: DishStatus;
  launch_before: string | null;
  model_version_id: number | null;
  decision: Decision | null;
}

export interface Forecast {
  service_day_id: number;
  now: string;
  close_time: string;
  minutes_to_close: number;
  attendance: Attendance;
  kpis: { dishes_to_launch: number; late: number; total_pieces: number; avoided_waste_mad: number };
  dishes: DishForecast[];
}

export interface ModelReport {
  dish_id: number;
  dish_name: string;
  source: "synthetic" | "imported";
  n_rows: number;
  n_test: number;
  seconds: number;
  trained_at: string;
  q_star: number;
  cost_model: number;
  cost_chef: number;
  cost_gap_pct: number;
  mae_model: number;
  mae_baseline: number;
  coverage: number;
  waste_model: number;
  short_model: number;
  waste_chef: number;
  short_chef: number;
  importances: { feature: string; label: string; share: number }[];
  points: { day: number; actual: number; median: number; low: number; high: number }[];
}

export interface DishSummary {
  dish_id: number;
  name: string;
  source: string;
  mae_model: number;
  coverage: number;
  cost_gap_pct: number;
}

export interface ImportResult {
  lines: number;
  valid: number;
  retrained: string[];
  too_few_rows: string[];
  errors: { line: number; message: string }[];
}

export interface Report {
  establishment: string;
  title: string;
  leftovers_reduction: number;
  kpis: {
    net_gain_mad: number;
    avoided_mad: number;
    input_cost_mad: number;
    subscription_mad: number;
    leftovers_per_100_with: number;
    leftovers_per_100_without: number;
    stockout_minutes_with: number;
    stockout_minutes_without: number;
  };
  advice_gap: { decisions: number; corrections: number; mean_gap_pieces: number };
  days: {
    day: number;
    with_advice: boolean;
    leftovers_per_100: number;
    stockout_minutes: number;
  }[];
  dishes: { name: string; avoided_mad: number }[];
}

export interface CostSettings {
  cost_stockout_mad: number;
  cost_waste_mad: number;
  critical_ratio: number;
}

export interface User {
  id: number;
  email: string;
  role: Role;
  is_active: boolean;
}

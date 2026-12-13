export type Role = "accueil" | "cuisine" | "direction";
export type Segment = "hotel" | "restaurant" | "cafe";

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

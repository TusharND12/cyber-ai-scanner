import axios from 'axios';

const API_BASE = '/api';

export const scanWebsite = async (url) => {
  const { data } = await axios.post(`${API_BASE}/scan`, { url });
  return data;
};

export const runAttacks = async (url) => {
  const { data } = await axios.post(`${API_BASE}/scan/attacks`, { url });
  return data;
};

export const getReport = async (id) => {
  const { data } = await axios.get(`${API_BASE}/scan/report/${id}`);
  return data;
};

export const getReports = async () => {
  const { data } = await axios.get(`${API_BASE}/scan/reports`).catch(() => ({ data: [] }));
  return Array.isArray(data) ? data : [];
};

export const getReportPdf = (id) => {
  return `${API_BASE}/report/${id}/pdf`;
};

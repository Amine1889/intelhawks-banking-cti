import axios from 'axios'

const client = axios.create({
  baseURL: 'http://localhost:8000',
  timeout: 15000,
  headers: {
    'Content-Type': 'application/json',
  },
})

client.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.code === 'ERR_NETWORK') {
      console.warn('[TIP API] Backend unreachable — is the server running on port 8000?')
    }
    return Promise.reject(error)
  }
)

export default client

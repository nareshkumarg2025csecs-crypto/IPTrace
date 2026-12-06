import unittest
from unittest.mock import Mock, patch

from geolocation import lookup_ip


class GeolocationTests(unittest.TestCase):
    @patch("geolocation.requests.get")
    def test_invalid_coordinates_are_not_exposed(self, get):
        response = Mock()
        response.json.return_value = {
            "loc": "91,181",
            "org": "AS123 Example Network",
            "country": "US",
        }
        get.return_value = response
        result = lookup_ip("8.8.8.8")
        self.assertIsNone(result["latitude"])
        self.assertIsNone(result["longitude"])

    def test_non_public_ip_is_rejected_before_provider_request(self):
        with patch("geolocation.requests.get") as get:
            with self.assertRaises(ValueError):
                lookup_ip("127.0.0.1")
            get.assert_not_called()


if __name__ == "__main__":
    unittest.main()

/*|-----------------------------------------------------------------------------------|*/
/*|Project: Water Level Monitor - HTTPS - ESP32 + HC-SR04 / JSN-SR04T / HY-SRF05      |*/
/*|ESP32 (DevKit, Generic) - ESP-IDF v6.1.1                                           |*/
/*|Author: Martin Chlebovec (martinius96)                                             |*/
/*|E-mail: martinius96@gmail.com                                                      |*/
/*|More info: your-iot.github.io/Watmonitor/                                          |*/
/*|Test web interface for HTTPS protocol: https://hladinomer.eu/?lang=en              |*/
/*|Revision: 27th Dec 2026                                                            |*/
/*|-----------------------------------------------------------------------------------|*/

#include <string.h>
#include <stdlib.h>
#include <inttypes.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_system.h"
#include "nvs_flash.h"
#include "protocol_examples_common.h"
#include "esp_netif.h"

#include "mbedtls/platform.h"
#include "mbedtls/net_sockets.h"
#include "mbedtls/esp_debug.h"
#include "mbedtls/ssl.h"
#include "mbedtls/entropy.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/error.h"
#ifdef CONFIG_MBEDTLS_SSL_PROTO_TLS1_3
#include "psa/crypto.h"
#endif
#include "esp_crt_bundle.h"

#include "ultrasonic.h"

/* Constants that aren't configurable in menuconfig */

#define MAX_DISTANCE_CM 450 // 5m max
#define GPIO_TRIGGER	24 //wire to Trigger pin of HC-SR04
#define GPIO_ECHO	23 //wire to Echo pin of HC-SR04

// Webserver
/* Constants that aren't configurable in menuconfig */
#define WEB_SERVER "hladinomer.eu"
#define WEB_PORT "443"


static const char *TAG = "https_request"; //prints from HTTPS task
static const char *TAG2 = "ultrasonic_measurement"; //prints from ultrasonic measurement task

QueueHandle_t  q=NULL;
static void ultrasonic(void *pvParamters)
{
	ultrasonic_sensor_t sensor = {
		.trigger_pin = GPIO_TRIGGER,
		.echo_pin = GPIO_ECHO
	};

	ultrasonic_init(&sensor);
  uint32_t distance = 0;
    if(q == NULL){
        printf("Queue is not ready \n");
        return;
    }
	while (true) {
  uint32_t avg_distance = 0;
  int index_loop = 1;
  while(index_loop<=10){
		esp_err_t res = ultrasonic_measure_cm(&sensor, MAX_DISTANCE_CM, &distance);
		if (res != ESP_OK) {
			printf("Error: ");
			switch (res) {
				case ESP_ERR_ULTRASONIC_PING:
					printf("Cannot ping (device is in invalid state)\n");
					break;
				case ESP_ERR_ULTRASONIC_PING_TIMEOUT:
					printf("Ping timeout (no device found)\n");
					break;
				case ESP_ERR_ULTRASONIC_ECHO_TIMEOUT:
					printf("Echo timeout (i.e. distance too big)\n");
					break;
				default:
					printf("%d\n", res);
			}
		} else {
			printf("Measurement %d: %ld cm\n", index_loop, distance);
            vTaskDelay(30 / portTICK_PERIOD_MS);
       avg_distance +=  distance;
      index_loop++;
		}
    }
      avg_distance = avg_distance / 10;
      distance  = avg_distance;
      xQueueSend(q,(void *)&distance,(TickType_t )0); // add the value to the queue
            for(int countdown = 300; countdown >= 0; countdown--) { //300s countdown before sending again
            ESP_LOGI(TAG2, "%d... ", countdown);
            vTaskDelay(1000 / portTICK_PERIOD_MS);
        }
	}
}

static void https_get_task(void *pvParameters)
{
    uint32_t distance_to_send;
    char buf[512];
    int ret, len;

    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context ctr_drbg;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_net_context server_fd;

    mbedtls_ssl_init(&ssl);
    mbedtls_ctr_drbg_init(&ctr_drbg);
    mbedtls_ssl_config_init(&conf);
    mbedtls_entropy_init(&entropy);

    mbedtls_ctr_drbg_seed(&ctr_drbg, mbedtls_entropy_func, &entropy, NULL, 0);
    esp_crt_bundle_attach(&conf);

    mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &ctr_drbg);
    mbedtls_ssl_setup(&ssl, &conf);

    while (1) {
        if (xQueueReceive(q, &distance_to_send, portMAX_DELAY)) {
            char values[128];
            char REQUEST[512];
            snprintf(values, sizeof(values), "hodnota=%" PRIu32 "&token=123456789", distance_to_send);
            snprintf(REQUEST, sizeof(REQUEST),
                     "POST /data.php HTTP/1.1\r\n"
                     "Host: " WEB_SERVER "\r\n"
                     "User-Agent: ESP32-IDF\r\n"
                     "Content-Type: application/x-www-form-urlencoded\r\n"
                     "Content-Length: %d\r\n"
                     "Connection: close\r\n"
                     "\r\n"
                     "%s", (int)strlen(values), values);

            mbedtls_net_init(&server_fd);
            if ((ret = mbedtls_net_connect(&server_fd, WEB_SERVER, WEB_PORT, MBEDTLS_NET_PROTO_TCP)) != 0) {
                goto cleanup;
            }

            mbedtls_ssl_set_hostname(&ssl, WEB_SERVER);
            mbedtls_ssl_set_bio(&ssl, &server_fd, mbedtls_net_send, mbedtls_net_recv, NULL);

            while ((ret = mbedtls_ssl_handshake(&ssl)) != 0) {
                if (ret != MBEDTLS_ERR_SSL_WANT_READ && ret != MBEDTLS_ERR_SSL_WANT_WRITE) goto cleanup;
            }

            mbedtls_ssl_write(&ssl, (const unsigned char *)REQUEST, strlen(REQUEST));
            
            do {
                len = sizeof(buf) - 1;
                bzero(buf, sizeof(buf));
                ret = mbedtls_ssl_read(&ssl, (unsigned char *)buf, len);
                if (ret > 0) printf("%s", buf);
            } while (ret > 0);

        cleanup:
            mbedtls_ssl_session_reset(&ssl);
            mbedtls_net_free(&server_fd);
        }
    }
}

void app_main(void)
{
    ESP_ERROR_CHECK( nvs_flash_init() );
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    esp_err_t err = esp_wifi_set_band_mode(WIFI_BAND_MODE_5G_ONLY);
if (err != ESP_OK) {
    ESP_LOGE(TAG, "set_band_mode failed: %s", esp_err_to_name(err));
}
    ESP_ERROR_CHECK(example_connect());
     q=xQueueCreate(20, sizeof(unsigned long)); //Create queue with 20 values of unsigned long size
    if(q != NULL){
        printf("Queue is created\n");
        vTaskDelay(1000/portTICK_PERIOD_MS); //wait for a second
        xTaskCreate(&ultrasonic, "ultrasonic", 2048, NULL, 5, NULL);
        printf("Measurement task  started\n");
        xTaskCreate(&https_get_task, "https_get_task", 8192, NULL, 5, NULL);
        printf("HTTPS socket task  started\n");
    }else{
        printf("Queue creation failed");
    }  
}

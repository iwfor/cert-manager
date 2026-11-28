# frozen_string_literal: true

require 'net/http'
require 'uri'
require 'json'
require 'securerandom'
require_relative 'base'

module CertManager
  module DNSProviders
    # Dreamhost DNS provider using the v1 REST API (https://api.dreamhost.com/v1).
    # The legacy ?cmd= API was shut off in November 2026.
    #
    # Required credentials:
    #   - api_key: Dreamhost API key with the dns:read and dns:write permissions
    #
    # Records have no IDs: they are addressed by zone, relative name, type and
    # value. Writes are asynchronous (HTTP 202 + a task), so each add/delete
    # waits for its task to succeed before returning.
    #
    # @example Configuration
    #   providers:
    #     dreamhost_dns:
    #       type: dreamhost
    #       credentials:
    #         api_key: ENC[v1:...]
    #       zones:
    #         - example.org
    #
    class Dreamhost < Base
      API_BASE = 'https://api.dreamhost.com/v1'

      # Task polling: interval and overall limit, in seconds. Writes can take
      # minutes (a 185s task has been observed), so the limit is generous
      TASK_POLL_INTERVAL = 5
      TASK_TIMEOUT = 300
      TASK_PENDING = 'scheduled'
      TASK_SUCCESS = 'success'

      def self.provider_type
        'dreamhost'
      end

      def self.required_credentials
        ['api_key']
      end

      def self.secret_credentials
        ['api_key']
      end

      def initialize(name, credentials)
        super
        @api_key = credentials['api_key']
      end

      # Add a TXT record and wait for Dreamhost to apply it
      #
      # @param domain [String] The domain being validated (selects the zone)
      # @param record_name [String] Full DNS record name
      # @param value [String] The challenge token value
      # @return [String] JSON identifier with record_name and value for removal
      def add_txt_record(domain, record_name, value)
        zone = extract_root_domain(domain)
        body = { records: [{ name: relative_name(record_name, zone), type: 'TXT',
                             fields: { content: unquote_txt_value(value) } }] }

        write_request(Net::HTTP::Post, zone, body, 'add TXT record')

        { record_name: record_name, value: value }.to_json
      end

      # Remove a TXT record and wait for Dreamhost to apply it. A record that
      # no longer exists is treated as already removed.
      #
      # @param domain [String] The domain that was validated (selects the zone)
      # @param record_id [String] JSON identifier from add_txt_record
      # @param value [String] The challenge value (used if record_id doesn't contain it)
      # @return [Boolean] True if successful
      def remove_txt_record(domain, record_id, value = nil)
        info = parse_record_id(record_id, value)
        wanted = unquote_txt_value(info[:value])

        # Delete with the exact value Dreamhost stores, as listed
        record = find_txt_records(domain, info[:record_name]).find { |r| unquote_txt_value(r[:value]) == wanted }
        return true unless record

        zone = extract_root_domain(domain)
        body = { record: { name: relative_name(info[:record_name], zone), type: 'TXT', value: record[:value] } }
        write_request(Net::HTTP::Delete, zone, body, 'remove TXT record', missing_ok: true)
        true
      end

      # List DNS records in a zone, optionally filtered
      #
      # @param domain [String] A domain in the zone to query
      # @param name [String, nil] Relative record name filter
      # @param type [String, nil] Record type filter
      # @return [Array<Hash>] Records as returned by the API
      def list_records(domain, name: nil, type: nil)
        zone = extract_root_domain(domain)
        uri = zone_uri(zone)
        query = { name: name, type: type }.compact
        uri.query = URI.encode_www_form(query) unless query.empty?

        data = request_json(Net::HTTP::Get.new(uri), 'list records')
        data['data'] || []
      end

      # Find existing TXT records with the given full name
      #
      # @param domain [String] A domain in the zone to search
      # @param record_name [String] Full DNS record name
      # @return [Array<Hash>] Matching records (:id, :record_name, :value)
      def find_txt_records(domain, record_name)
        zone = extract_root_domain(domain)
        records = list_records(domain, name: relative_name(record_name, zone), type: 'TXT')

        records.select { |r| r['type'] == 'TXT' && r['domain'].to_s.casecmp?(record_name.chomp('.')) }.map do |r|
          {
            id: { record_name: record_name, value: r['value'] }.to_json,
            record_name: r['domain'],
            value: r['value']
          }
        end
      end

      # The v1 API has no account-wide DNS listing, so credentials can only be
      # checked against a configured zone
      def verify_credentials(zones = [])
        zones.any? ? super : false
      end

      # Override propagation wait - Dreamhost can be slower
      def wait_for_propagation(seconds: 120, record_name: nil, value: nil)
        super(seconds: seconds, record_name: record_name, value: value)
      end

      private

      def zone_uri(zone)
        URI("#{API_BASE}/dns/#{URI.encode_www_form_component(zone)}")
      end

      # Record name relative to the zone ('@' for the apex)
      def relative_name(record_name, zone)
        relative = extract_relative_name(record_name, zone)
        relative.empty? ? '@' : relative
      end

      # Send an asynchronous write (POST/DELETE) and wait for its task
      def write_request(klass, zone, body, operation, missing_ok: false)
        request = klass.new(zone_uri(zone))
        request['Content-Type'] = 'application/json'
        request['Idempotency-Key'] = SecureRandom.uuid
        request.body = body.to_json

        data = request_json(request, operation, missing_ok: missing_ok)
        wait_for_task(data, operation) if data
      end

      # Poll a write's task until it leaves the scheduled state
      def wait_for_task(data, operation)
        task_id = data['taskId']
        status = data['status']
        deadline = monotonic_now + TASK_TIMEOUT

        while status == TASK_PENDING
          if monotonic_now >= deadline
            raise DNSProviderError, "Dreamhost API timed out waiting to #{operation} (task #{task_id}); " \
                                       "the change may still apply, so run `cleanup` for this certificate later"
          end

          pause(TASK_POLL_INTERVAL)
          task = request_json(Net::HTTP::Get.new(URI("#{API_BASE}/tasks/#{task_id}")), "check task #{task_id}")
          status = task['status']
        end

        return if status.nil? || status == TASK_SUCCESS

        raise DNSProviderError, "Dreamhost API failed to #{operation}: task #{task_id} ended with status '#{status}'"
      end

      # Perform an authenticated request and parse the JSON body
      # @return [Hash, nil] parsed body, or nil for a 404 when missing_ok
      def request_json(request, operation, missing_ok: false)
        request['Authorization'] = "Bearer #{@api_key}"
        request['Accept'] = 'application/json'

        response = make_http_request(request.uri, request)
        return nil if missing_ok && response.code == '404'

        raise DNSProviderError, error_message(response, operation) unless response.is_a?(Net::HTTPSuccess)

        body = response.body.to_s
        body.strip.empty? ? {} : JSON.parse(body)
      rescue JSON::ParserError => e
        raise DNSProviderError, "Dreamhost API returned invalid JSON: #{e.message}\nBody: #{body[0..500]}"
      end

      def error_message(response, operation)
        data = begin
          JSON.parse(response.body.to_s)
        rescue JSON::ParserError
          {}
        end
        data = {} unless data.is_a?(Hash)

        message = +"Dreamhost API failed to #{operation}: HTTP #{response.code}"
        message << " #{data['code']}" if data['code']
        message << " - #{data['message']}" if data['message']
        permissions = Array(data['requiredPermissions'])
        message << " (the API key needs: #{permissions.join(', ')})" if permissions.any?
        message << " (retry after #{response['Retry-After']}s)" if response['Retry-After']
        message
      end

      def monotonic_now
        Process.clock_gettime(Process::CLOCK_MONOTONIC)
      end

      def pause(seconds)
        sleep(seconds)
      end
    end
  end
end

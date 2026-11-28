# frozen_string_literal: true

require_relative 'test_helper'

class DreamhostProviderTest < Test::Unit::TestCase
  Request = Struct.new(:method, :path, :query, :headers, :body)

  # Provider whose HTTP calls are answered from a queue of [code, body, headers]
  def provider_with(*responses)
    provider = CertManager::DNSProviders::Dreamhost.new('dh', { 'api_key' => 'secret-key' })
    requests = []
    provider.define_singleton_method(:make_http_request) do |uri, request, **|
      requests << Request.new(request.method, uri.path, uri.query,
                              request.each_header.to_h, request.body && JSON.parse(request.body))
      code, body, headers = responses.shift || raise('unexpected request')
      response = Net::HTTPResponse::CODE_TO_OBJ[code.to_s].new('1.1', code.to_s, '')
      (headers || {}).each { |k, v| response[k] = v }
      response.instance_variable_set(:@body, body.is_a?(String) ? body : body.to_json)
      response.instance_variable_set(:@read, true)
      response
    end
    provider.define_singleton_method(:pause) { |_seconds| nil }
    [provider, requests]
  end

  def txt(name, domain, value)
    { 'name' => name, 'domain' => domain, 'type' => 'TXT', 'value' => value, 'fields' => { 'content' => value } }
  end

  def test_add_posts_relative_record_and_waits_for_task
    provider, requests = provider_with(
      [202, { 'taskId' => '7', 'status' => 'scheduled' }],
      [200, { 'taskId' => '7', 'status' => 'scheduled' }],
      [200, { 'taskId' => '7', 'status' => 'success' }]
    )

    id = provider.add_txt_record('www.sub.example.com', '_acme-challenge.www.sub.example.com', 'tok')

    post = requests.first
    assert_equal 'POST', post.method
    assert_equal '/v1/dns/example.com', post.path
    assert_equal 'Bearer secret-key', post.headers['authorization']
    assert_equal 'application/json', post.headers['content-type']
    assert post.headers['idempotency-key']
    assert_equal({ 'records' => [{ 'name' => '_acme-challenge.www.sub', 'type' => 'TXT',
                                   'fields' => { 'content' => 'tok' } }] }, post.body)
    assert_equal ['/v1/tasks/7'] * 2, requests.drop(1).map(&:path)
    assert_equal({ 'record_name' => '_acme-challenge.www.sub.example.com', 'value' => 'tok' }, JSON.parse(id))
  end

  def test_add_raises_when_task_fails
    provider, = provider_with([202, { 'taskId' => '8', 'status' => 'failure' }])
    error = assert_raise(CertManager::DNSProviders::DNSProviderError) do
      provider.add_txt_record('example.com', '_acme-challenge.example.com', 'tok')
    end
    assert_match(/task 8 ended with status 'failure'/, error.message)
  end

  def test_add_times_out_on_stuck_task
    stuck = [200, { 'taskId' => '9', 'status' => 'scheduled' }]
    provider, = provider_with([202, stuck[1]], *Array.new(5, stuck))
    clock = 0
    provider.define_singleton_method(:monotonic_now) { clock += 100 }

    error = assert_raise(CertManager::DNSProviders::DNSProviderError) do
      provider.add_txt_record('example.com', '_acme-challenge.example.com', 'tok')
    end
    assert_match(/timed out/, error.message)
  end

  def test_errors_include_code_message_and_permissions
    provider, = provider_with(
      [403, { 'code' => 'forbidden', 'message' => 'Nope', 'requiredPermissions' => ['dns:write'] }]
    )
    error = assert_raise(CertManager::DNSProviders::DNSProviderError) do
      provider.add_txt_record('example.com', '_acme-challenge.example.com', 'tok')
    end
    assert_equal 'Dreamhost API failed to add TXT record: HTTP 403 forbidden - Nope (the API key needs: dns:write)',
                 error.message
  end

  def test_rate_limit_error_reports_retry_after
    provider, = provider_with([429, { 'code' => 'rate_limited' }, { 'Retry-After' => '30' }])
    error = assert_raise(CertManager::DNSProviders::DNSProviderError) do
      provider.list_records('example.com')
    end
    assert_match(/HTTP 429 rate_limited \(retry after 30s\)/, error.message)
  end

  def test_find_txt_records_filters_by_name
    provider, requests = provider_with(
      [200, { 'data' => [txt('_acme-challenge', '_acme-challenge.example.com', 'a'),
                         txt('_acme-challenge.www', '_acme-challenge.www.example.com', 'b')] }]
    )

    records = provider.find_txt_records('example.com', '_acme-challenge.example.com')

    assert_equal 'name=_acme-challenge&type=TXT', requests.first.query
    assert_equal ['a'], records.map { |r| r[:value] }
  end

  def test_remove_deletes_listed_value_and_waits
    provider, requests = provider_with(
      [200, { 'data' => [txt('_acme-challenge', '_acme-challenge.example.com', 'other'),
                         txt('_acme-challenge', '_acme-challenge.example.com', 'tok')] }],
      [202, { 'taskId' => '3', 'status' => 'success' }]
    )
    id = { record_name: '_acme-challenge.example.com', value: '"tok"' }.to_json

    assert provider.remove_txt_record('example.com', id)

    delete = requests.last
    assert_equal 'DELETE', delete.method
    assert_equal '/v1/dns/example.com', delete.path
    assert_equal({ 'record' => { 'name' => '_acme-challenge', 'type' => 'TXT', 'value' => 'tok' } }, delete.body)
  end

  def test_remove_skips_missing_record
    provider, requests = provider_with([200, { 'data' => [] }])
    id = { record_name: '_acme-challenge.example.com', value: 'tok' }.to_json

    assert provider.remove_txt_record('example.com', id)
    assert_equal 1, requests.length
  end

  def test_remove_tolerates_404_on_delete
    provider, = provider_with(
      [200, { 'data' => [txt('_acme-challenge', '_acme-challenge.example.com', 'tok')] }],
      [404, { 'code' => 'not_found' }]
    )
    assert provider.remove_txt_record('example.com', '_acme-challenge.example.com', 'tok')
  end

  def test_cleanup_removes_every_challenge_record
    listing = [200, { 'data' => [txt('_acme-challenge', '_acme-challenge.example.com', 'a'),
                                 txt('_acme-challenge', '_acme-challenge.example.com', 'b')] }]
    done = [202, { 'taskId' => '1', 'status' => 'success' }]
    provider, requests = provider_with(listing, listing, done, listing, done)

    assert_equal 2, provider.cleanup_challenge_records('example.com')
    assert_equal %w[a b], requests.select { |r| r.method == 'DELETE' }.map { |r| r.body['record']['value'] }
  end

  def test_verify_credentials_needs_a_zone
    provider, requests = provider_with([200, { 'data' => [] }])
    assert_equal false, provider.verify_credentials([])
    assert_empty requests
    assert provider.verify_credentials(['example.com'])
    assert_equal '/v1/dns/example.com', requests.first.path
  end
end

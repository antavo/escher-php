<?php

use Escher\Exception;
use Escher\RequestCanonicalizer;
use Escher\Utils;


class EncodedPlusTest extends TestBase
{
    const ACCESS_KEY_ID = 'th3K3y';
    const SECRET = 'very_secure';
    const DATE = '20110909T233600Z';

    /**
     * @test
     * @dataProvider encodedPlusProvider
     * @param string $uri
     * @param string $legacySignature
     * @param string $keepSignature
     * @throws Exception
     */
    public function itShouldAuthenticateRequestSignedWithEncodedPlusKept($uri, $legacySignature, $keepSignature)
    {
        $accessKeyId = $this->authenticateHeaderSignedRequest($uri, $keepSignature);
        $this->assertEquals(self::ACCESS_KEY_ID, $accessKeyId);
    }

    /**
     * @test
     * @dataProvider encodedPlusProvider
     * @param string $uri
     * @param string $legacySignature
     * @param string $keepSignature
     * @throws Exception
     */
    public function itShouldStillAuthenticateRequestSignedWithPlusTreatedAsSpace($uri, $legacySignature, $keepSignature)
    {
        $accessKeyId = $this->authenticateHeaderSignedRequest($uri, $legacySignature);
        $this->assertEquals(self::ACCESS_KEY_ID, $accessKeyId);
    }

    /**
     * @test
     * @dataProvider encodedPlusProvider
     * @param string $uri
     * @param string $legacySignature
     * @param string $keepSignature
     */
    public function itShouldKeepSigningWithPlusTreatedAsSpace($uri, $legacySignature, $keepSignature)
    {
        $headers = $this->createEscher('us-east-1/host/aws4_request')->signRequest(
            self::ACCESS_KEY_ID,
            self::SECRET,
            'GET',
            'http://example.com' . $uri,
            '',
            array(),
            array(),
            Utils::parseLongDate(self::DATE)
        );

        $this->assertContains('Signature=' . $legacySignature, $headers['x-ems-auth']);
    }

    /**
     * @test
     * @dataProvider encodedPlusProvider
     * @param string $uri
     * @param string $legacySignature
     * @param string $keepSignature
     */
    public function itShouldCalculateSignatureKeepingEncodedPlus($uri, $legacySignature, $keepSignature)
    {
        $escher = $this->createEscher('us-east-1/host/aws4_request');
        $headers = array('x-ems-date' => self::DATE, 'host' => 'example.com');
        $signedHeaders = array('host', 'x-ems-date');
        $date = Utils::parseLongDate(self::DATE);
        $url = 'http://example.com' . $uri;

        $this->assertEquals(
            $legacySignature,
            $escher->getSignature(self::SECRET, $date, 'GET', $url, '', $headers, $signedHeaders)
        );
        $this->assertEquals(
            $keepSignature,
            $escher->getSignatureKeepingEncodedPlus(self::SECRET, $date, 'GET', $url, '', $headers, $signedHeaders)
        );
    }

    public function encodedPlusProvider()
    {
        return array(
            'plus in value (email)' => array(
                '/entities/custom/bookmarked_reward?customer=jane%2B1%40example.com',
                '92dc3fe772250fe1cf353b4a5cea0731daa3507133979ff6d84845be73d7abec',
                '14a2ae04640ea684a7467919139cf19b5cdf2b0522d638b51fc21eeed693fde1',
            ),
            'plus in value (phone number)' => array(
                '/customers?mobile_phone=%2B15550100&match=exact',
                '6b167618b3383332e93b64741525e908fc0018b3040748c6a26e5a096880fa29',
                '6059e9c9c167a06bde6db44e8d3a9ec18ada169ff1deb2d4d011b3509e2ac0b3',
            ),
            'plus in key' => array(
                '/path?a%2Bb=c&x=y',
                'c33eb8710d31faaadc799ae1800d99c3cbbc87d701a1d3f0ddad3c68ebc96c5f',
                'e906cbaf1900bf81160a330d4a721dfee3592b0fe358e98f770476f2e8551c8d',
            ),
            'plus and encoded space in value' => array(
                '/path?q=a%2Bb%20c',
                'e190c1135286051e57ef54d5c90bd99b25605bed4f1fb0509542cb9d88c9fd22',
                '7e19b29dacfc57e499ab5e6a20df1b7b8d08ef1643661cf9b63b01b529828b14',
            ),
            'literal plus is a space in both variants' => array(
                '/path?q=a+b',
                '91e4bfa4e64eeb2686e0c250dd0d205c91ccca9cdca4d95843072b808f435740',
                '91e4bfa4e64eeb2686e0c250dd0d205c91ccca9cdca4d95843072b808f435740',
            ),
        );
    }

    /**
     * @test
     * @expectedException Escher\Exception
     * @expectedExceptionMessage The signatures do not match
     * @expectedExceptionCode 6001
     */
    public function itShouldRejectTamperedValueSignedWithEncodedPlusKept()
    {
        $this->authenticateHeaderSignedRequest(
            '/entities/custom/bookmarked_reward?customer=jane%2B2%40example.com',
            '14a2ae04640ea684a7467919139cf19b5cdf2b0522d638b51fc21eeed693fde1'
        );
    }

    /**
     * @test
     * @expectedException Escher\Exception
     * @expectedExceptionMessage The signatures do not match
     * @expectedExceptionCode 6001
     */
    public function itShouldRejectWrongSignatureWithEncodedPlus()
    {
        $this->authenticateHeaderSignedRequest(
            '/entities/custom/bookmarked_reward?customer=jane%2B1%40example.com',
            str_repeat('0', 64)
        );
    }

    /**
     * @test
     * @expectedException Escher\Exception
     * @expectedExceptionMessage The signatures do not match
     * @expectedExceptionCode 6001
     */
    public function itShouldRejectWrongSignatureWithoutEncodedPlus()
    {
        $this->authenticateHeaderSignedRequest('/path?q=a+b', str_repeat('0', 64));
    }

    /**
     * @test
     */
    public function itShouldNotChangeUrlEncodeQueryString()
    {
        $this->assertEquals(
            'customer=jane%201%40example.com',
            RequestCanonicalizer::urlEncodeQueryString('customer=jane%2B1%40example.com')
        );
        $this->assertEquals(
            'customer=jane%201%40example.com',
            RequestCanonicalizer::urlEncodeQueryString('customer=jane+1%40example.com')
        );
    }

    /**
     * @test
     */
    public function itShouldKeepEncodedPlusInUrlEncodeQueryStringKeepingEncodedPlus()
    {
        $this->assertEquals(
            'customer=jane%2B1%40example.com',
            RequestCanonicalizer::urlEncodeQueryStringKeepingEncodedPlus('customer=jane%2B1%40example.com')
        );
        $this->assertEquals(
            'a%2Bb=c&x=y',
            RequestCanonicalizer::urlEncodeQueryStringKeepingEncodedPlus('x=y&a%2Bb=c')
        );
        $this->assertEquals(
            'customer=jane%201%40example.com',
            RequestCanonicalizer::urlEncodeQueryStringKeepingEncodedPlus('customer=jane+1%40example.com')
        );
    }

    /**
     * @test
     * @throws Exception
     */
    public function itShouldValidatePresignedUrlWithEncodedPlusSignedTheLegacyWay()
    {
        $escher = $this->createEscher('us-east-1/host/aws4_request');
        $presignedUrl = $escher->presignUrl(
            self::ACCESS_KEY_ID,
            self::SECRET,
            'http://example.com/customers?mobile_phone=%2B15550100&match=exact',
            86400,
            Utils::parseLongDate(self::DATE)
        );

        $this->authenticatePresignedUrl($presignedUrl);
    }

    /**
     * @test
     * @throws Exception
     */
    public function itShouldValidatePresignedUrlWithEncodedPlusSignedKeepingIt()
    {
        $escher = $this->createEscher('us-east-1/host/aws4_request');
        $presignedUrl = $escher->presignUrl(
            self::ACCESS_KEY_ID,
            self::SECRET,
            'http://example.com/customers?mobile_phone=%2B15550100&match=exact',
            86400,
            Utils::parseLongDate(self::DATE)
        );
        $unsignedUrl = preg_replace('/&X-EMS-Signature=[0-9a-f]{64}$/', '', $presignedUrl);
        $keepSignature = $escher->getSignatureKeepingEncodedPlus(
            self::SECRET,
            Utils::parseLongDate(self::DATE),
            'GET',
            $unsignedUrl,
            Escher\Escher::UNSIGNED_PAYLOAD,
            array('host' => 'example.com'),
            array('host')
        );

        $this->authenticatePresignedUrl($unsignedUrl . '&X-EMS-Signature=' . $keepSignature);
    }

    /**
     * @test
     * @expectedException Escher\Exception
     * @expectedExceptionMessage The signatures do not match
     * @expectedExceptionCode 6001
     */
    public function itShouldRejectTamperedPresignedUrlWithEncodedPlus()
    {
        $escher = $this->createEscher('us-east-1/host/aws4_request');
        $presignedUrl = $escher->presignUrl(
            self::ACCESS_KEY_ID,
            self::SECRET,
            'http://example.com/customers?mobile_phone=%2B15550100&match=exact',
            86400,
            Utils::parseLongDate(self::DATE)
        );

        $this->authenticatePresignedUrl(str_replace('match=exact', 'match=other', $presignedUrl));
    }

    private function authenticateHeaderSignedRequest($uri, $signature)
    {
        $serverVars = array(
            'HTTP_X_EMS_DATE' => self::DATE,
            'HTTP_X_EMS_AUTH' => 'EMS-HMAC-SHA256 Credential=' . self::ACCESS_KEY_ID . '/20110909/us-east-1/host/aws4_request, SignedHeaders=host;x-ems-date, Signature=' . $signature,
            'REQUEST_TIME'    => $this->toTimestamp(self::DATE),
            'REQUEST_METHOD'  => 'GET',
            'HTTP_HOST'       => 'example.com',
            'REQUEST_URI'     => $uri,
            'HTTPS'           => '',
            'SERVER_PORT'     => '80',
            'SERVER_NAME'     => 'example.com',
        );
        $keyDB = array(self::ACCESS_KEY_ID => self::SECRET);
        return $this->createEscher('us-east-1/host/aws4_request')->authenticate($keyDB, $serverVars, '');
    }

    private function authenticatePresignedUrl($presignedUrl)
    {
        $serverVars = array(
            'REQUEST_TIME'    => $this->toTimestamp(self::DATE),
            'REQUEST_METHOD'  => 'GET',
            'HTTP_HOST'       => 'example.com',
            'REQUEST_URI'     => substr($presignedUrl, strlen('http://example.com')),
            'HTTPS'           => '',
            'SERVER_PORT'     => '80',
            'SERVER_NAME'     => 'example.com',
        );
        $keyDB = array(self::ACCESS_KEY_ID => self::SECRET);
        return $this->createEscher('us-east-1/host/aws4_request')->authenticate($keyDB, $serverVars);
    }

    private function toTimestamp($dateString)
    {
        return Utils::parseLongDate($dateString)->format('U');
    }
}
